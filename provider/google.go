package provider

import (
	oidc "github.com/andywang2011/go-oidc"
)

// NameGoogle is the registry key for the Google provider.
const NameGoogle = "google"

// NewGoogle builds a Google OIDC provider, or nil when the config is disabled or
// missing credentials so the registry skips it.
func NewGoogle(cfg GoogleConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	client, err := oidc.NewGoogle(oidc.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURI:  cfg.Callback,
	})
	if err != nil {
		return nil
	}
	return &oidcProvider{name: NameGoogle, client: client}
}

// GoogleConfig configures Google OIDC sign-in.
type GoogleConfig = OAuthConfig
