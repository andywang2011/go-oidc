// Package defaults registers built-in provider factories by name.
package defaults

import (
	"github.com/andywang2011/go-oidc/provider"
)

// Factory builds a Provider from a name-specific config map payload.
// Callers typically decode JSON into the typed config expected by the name.
type Factory func(name string, cfg provider.OIDCConfig) provider.Provider

var factories = map[string]Factory{}

// Register adds a factory under name.
func Register(name string, f Factory) {
	factories[name] = f
}

// Get returns a registered factory.
func Get(name string) (Factory, bool) {
	f, ok := factories[name]
	return f, ok
}

// Names returns registered factory names.
func Names() []string {
	out := make([]string, 0, len(factories))
	for n := range factories {
		out = append(out, n)
	}
	return out
}

func init() {
	Register("oidc", provider.NewOIDCGeneric)
	Register("okta", provider.NewOIDCGeneric)
	Register("keycloak", provider.NewOIDCGeneric)
	Register(provider.NameGoogle, func(name string, cfg provider.OIDCConfig) provider.Provider {
		return provider.NewGoogle(provider.GoogleConfig{
			Enabled: cfg.Enabled, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Callback: cfg.Callback,
		})
	})
	Register(provider.NameMicrosoft, provider.NewOIDCGeneric)
}
