package oidc

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	base := Config{
		ClientID:    "client",
		Issuer:      "https://issuer.example",
		RedirectURI: "https://app/callback",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"missing client id", func() Config { c := base; c.ClientID = ""; return c }()},
		{"missing issuer and discovery", func() Config { c := base; c.Issuer = ""; return c }()},
		{"missing redirect", func() Config { c := base; c.RedirectURI = ""; return c }()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatal("expected error")
			}
		})
	}

	discoveryOnly := Config{
		ClientID:     "client",
		DiscoveryURL: "https://issuer.example/.well-known/openid-configuration",
		RedirectURI:  "https://app/callback",
	}
	if err := discoveryOnly.Validate(); err != nil {
		t.Fatalf("discovery url only: %v", err)
	}
}

func TestConfigDefaultScopes(t *testing.T) {
	cfg := ConfigDefault()
	scopes := cfg.resolvedScopes()
	if len(scopes) != 3 || scopes[0] != "openid" {
		t.Fatalf("unexpected scopes: %v", scopes)
	}
}

func TestConfigStringMasksClientSecret(t *testing.T) {
	c := Config{ClientID: "cid", ClientSecret: "TOP-SECRET"}
	for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(out, "TOP-SECRET") || !strings.Contains(out, "cid") {
			t.Fatalf("bad config rendering: %s", out)
		}
	}
}

func TestConfigValidate_IssuerSchemeAndOpenIDScope(t *testing.T) {
	base := Config{ClientID: "c", RedirectURI: "https://app/cb", Issuer: "https://idp.example"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	c := base
	c.Issuer = "http://idp.example"
	if c.Validate() == nil {
		t.Error("cleartext issuer accepted")
	}
	c = base
	c.Scopes = []string{"profile", "email"}
	if c.Validate() == nil {
		t.Error("scopes without openid accepted")
	}
}
