package provider

import (
	"strings"

	oidc "github.com/andywang2011/go-oidc"
)

// NewOIDCGeneric builds a discovery-based OIDC provider from OIDCConfig, or nil
// when the config is disabled or incomplete.
//
// For microsoft, Tenant is used when Issuer is empty; it goes through
// oidc.NewMicrosoft, which validates the tenant before it enters the issuer URL.
func NewOIDCGeneric(name string, cfg OIDCConfig) Provider {
	microsoftTenant := cfg.Issuer == "" && strings.EqualFold(name, NameMicrosoft) && cfg.Tenant != ""
	if !cfg.Enabled || name == "" || (cfg.Issuer == "" && !microsoftTenant) ||
		cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.Callback == "" {
		return nil
	}
	ocfg := oidc.Config{
		Issuer:       cfg.Issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURI:  cfg.Callback,
	}
	var (
		client oidc.Client
		err    error
	)
	if microsoftTenant {
		ocfg.TenantID = cfg.Tenant
		client, err = oidc.NewMicrosoft(ocfg)
	} else {
		client, err = oidc.NewClient(ocfg)
	}
	if err != nil {
		return nil
	}
	return &oidcProvider{name: name, client: client}
}
