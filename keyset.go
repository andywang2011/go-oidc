package oidc

import (
	"context"
	"crypto"
	"fmt"
	"net"
	"net/url"
	"time"
)

// KeySetConfig configures a KeySet. Zero durations use the DefaultJWKS* values.
type KeySetConfig struct {
	// JWKSURI is an https URL; http is accepted for loopback hosts only.
	JWKSURI    string
	HTTPClient HTTPDoer

	CacheTTL           time.Duration
	MinRefreshInterval time.Duration
	MaxStale           time.Duration
	OnRefreshError     func(ctx context.Context, err error, servingStale bool)
}

// KeySet resolves the public keys of a JWKS endpoint, for resource servers that
// verify access tokens issued elsewhere. It caches, refreshes single-flight and
// rate-limits refreshes for unknown key ids. Safe for concurrent use.
//
// The caller still has to check the algorithm, issuer, audience and expiry.
type KeySet struct {
	uri    string
	client HTTPDoer
	cache  *jwksCache
}

// NewKeySet validates cfg; nothing is fetched until the first Key call.
func NewKeySet(cfg KeySetConfig) (*KeySet, error) {
	u, err := url.Parse(cfg.JWKSURI)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("oidc: jwks uri %q is not an absolute URL", cfg.JWKSURI)
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, fmt.Errorf("oidc: jwks uri %q must use https", cfg.JWKSURI)
	}
	cache := newJWKSCache(cfg.CacheTTL, nil)
	if cfg.MinRefreshInterval > 0 {
		cache.minRefresh = cfg.MinRefreshInterval
	}
	if cfg.MaxStale > 0 {
		cache.maxStale = cfg.MaxStale
	}
	if cfg.OnRefreshError != nil {
		cache.onError = cfg.OnRefreshError
	}
	return &KeySet{uri: cfg.JWKSURI, client: cfg.HTTPClient, cache: cache}, nil
}

// Key returns the public key (*rsa.PublicKey or *ecdsa.PublicKey) named kid.
func (s *KeySet) Key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	return s.cache.lookup(ctx, s.client, s.uri, kid)
}
