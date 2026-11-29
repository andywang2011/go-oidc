// Package oidcgeneric builds a Provider from an arbitrary OIDC issuer
// (Okta, Auth0, Entra, Keycloak, …) via discovery.
package oidcgeneric

import "github.com/andywang2011/go-oidc/provider"

// Config is issuer-based OIDC client settings.
type Config struct {
	Enabled      bool
	Name         string
	Issuer       string
	ClientID     string
	ClientSecret string
	Callback     string
	Tenant       string
}

// New builds a provider.Provider, or nil when config is incomplete.
func New(cfg Config) provider.Provider {
	return provider.NewOIDCGeneric(cfg.Name, provider.OIDCConfig{
		Enabled:      cfg.Enabled,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Issuer:       cfg.Issuer,
		Tenant:       cfg.Tenant,
		Callback:     cfg.Callback,
	})
}
