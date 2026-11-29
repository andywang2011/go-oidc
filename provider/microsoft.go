package provider

import (
	oidc "github.com/andywang2011/go-oidc"
)

// NameMicrosoft is the registry key for Microsoft Entra ID.
const NameMicrosoft = "microsoft"

// NewMicrosoft builds a Microsoft OIDC provider, or nil when disabled / incomplete.
func NewMicrosoft(cfg MicrosoftConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	client, err := oidc.NewMicrosoft(oidc.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURI:  cfg.Callback,
		TenantID:     cfg.Tenant,
	})
	if err != nil {
		return nil
	}
	return &oidcProvider{name: NameMicrosoft, client: client}
}
