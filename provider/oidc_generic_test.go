package provider

import "testing"

func TestNewOIDCGenericMicrosoftTenantIsValidated(t *testing.T) {
	cfg := OIDCConfig{Enabled: true, ClientID: "id", ClientSecret: "s", Callback: "https://app/cb"}
	cfg.Tenant = "evil.com/../x?"
	if p := NewOIDCGeneric(NameMicrosoft, cfg); p != nil {
		t.Fatal("invalid tenant must not build a provider")
	}
	cfg.Tenant = "contoso.onmicrosoft.com"
	if p := NewOIDCGeneric(NameMicrosoft, cfg); p == nil {
		t.Fatal("valid tenant should build a provider")
	}
}
