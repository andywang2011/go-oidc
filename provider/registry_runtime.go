package provider

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

// ConfigSource reads runtime provider configuration rows (e.g. admin_config).
// Returning false means the row is missing / disabled / failed to parse.
type ConfigSource interface {
	// JSON unmarshals the config for (group, code, client) into out.
	JSON(ctx context.Context, group, code, client string, out any) bool
}

// Factory builds a Provider from a name and OIDCConfig. Used by runtime registry.
type Factory func(name string, cfg OIDCConfig) Provider

// WeChatFactory builds a WeChat provider from a typed config.
type WeChatFactory func(cfg WeChatConfig) Provider

// WeComFactory builds a WeCom provider from a typed config.
type WeComFactory func(cfg WeComConfig) Provider

type runtimeEntry struct {
	fp string
	p  Provider
}

// runtimeListedCodes are the provider codes List probes in the ConfigSource when
// no static provider is registered under them. Add a code here when a new
// provider can be enabled through runtime configuration only.
var runtimeListedCodes = []string{"okta", NameGoogle, NameApple, NameMicrosoft, NameWeChat, NameWeCom}

// RegistryRuntime extends Registry with fingerprint-cached ConfigSource providers.
type RegistryRuntime struct {
	*Registry
	src       ConfigSource
	client    string
	buildOIDC Factory
	buildWX   WeChatFactory
	buildWC   WeComFactory
	mu        sync.Mutex
	cache     map[string]runtimeEntry
}

// NewRegistryRuntime returns a registry that prefers ConfigSource rows over
// statically registered providers. buildOIDC defaults to NewOIDCGeneric;
// buildWX / buildWC default to NewWeChat / NewWeCom.
func NewRegistryRuntime(static *Registry, src ConfigSource, client string, buildOIDC Factory) *RegistryRuntime {
	if static == nil {
		static = NewRegistry()
	}
	if buildOIDC == nil {
		buildOIDC = NewOIDCGeneric
	}
	return &RegistryRuntime{
		Registry:  static,
		src:       src,
		client:    client,
		buildOIDC: buildOIDC,
		buildWX:   NewWeChat,
		buildWC:   NewWeCom,
		cache:     map[string]runtimeEntry{},
	}
}

// Get resolves a provider: runtime ConfigSource first, then static Registry.
func (r *RegistryRuntime) Get(ctx context.Context, name string) (Provider, error) {
	if r.src != nil {
		switch name {
		case NameWeChat:
			return r.getWeChat(ctx)
		case NameWeCom:
			return r.getWeCom(ctx)
		default:
			var row OIDCConfig
			if r.src.JSON(ctx, "sso", name, r.client, &row) {
				if !row.Enabled {
					return nil, fmt.Errorf("%w: %s (disabled)", ErrProviderNotFound, name)
				}
				fp := fmt.Sprintf("%v|%s|%s|%s|%s|%s", row.Enabled, row.ClientID, row.ClientSecret, row.Issuer, row.Tenant, row.Callback)
				return r.cached(name, fp, r.buildOIDC(name, row))
			}
		}
	}
	return r.Registry.Get(name)
}

func (r *RegistryRuntime) getWeChat(ctx context.Context) (Provider, error) {
	var row WeChatConfig
	if !r.src.JSON(ctx, "sso", NameWeChat, r.client, &row) {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, NameWeChat)
	}
	if !row.Enabled {
		return nil, fmt.Errorf("%w: %s (disabled)", ErrProviderNotFound, NameWeChat)
	}
	fp := fmt.Sprintf("%v|%s|%s|%s", row.Enabled, row.AppID, row.AppSecret, row.Callback)
	return r.cached(NameWeChat, fp, r.buildWX(row))
}

func (r *RegistryRuntime) getWeCom(ctx context.Context) (Provider, error) {
	var row WeComConfig
	if !r.src.JSON(ctx, "sso", NameWeCom, r.client, &row) {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, NameWeCom)
	}
	if !row.Enabled {
		return nil, fmt.Errorf("%w: %s (disabled)", ErrProviderNotFound, NameWeCom)
	}
	fp := fmt.Sprintf("%v|%s|%s|%s|%s", row.Enabled, row.CorpID, row.AgentID, row.Secret, row.Callback)
	return r.cached(NameWeCom, fp, r.buildWC(row))
}

func (r *RegistryRuntime) cached(name, fp string, p Provider) (Provider, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.cache[name]; ok && e.p != nil && e.fp == fp {
		return e.p, nil
	}
	if p == nil {
		return nil, fmt.Errorf("%w: %s (invalid config)", ErrProviderNotFound, name)
	}
	r.cache[name] = runtimeEntry{fp: fp, p: p}
	return p, nil
}

// List returns available provider names (static ∪ known runtime codes that resolve).
func (r *RegistryRuntime) List(ctx context.Context) []string {
	names := map[string]struct{}{}
	for _, n := range r.Registry.List() {
		names[n] = struct{}{}
	}
	if r.src != nil {
		for _, code := range runtimeListedCodes {
			names[code] = struct{}{}
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		if _, err := r.Get(ctx, name); err == nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
