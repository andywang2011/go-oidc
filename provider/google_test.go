package provider

import (
	"testing"

)

func TestNewGoogleDisabled(t *testing.T) {
	if p := NewGoogle(GoogleConfig{Enabled: false}); p != nil {
		t.Fatal("expected nil for disabled google")
	}
	if p := NewGoogle(GoogleConfig{Enabled: true, ClientID: "id"}); p != nil {
		t.Fatal("expected nil for incomplete google config")
	}
}

func TestNewGoogleEnabled(t *testing.T) {
	p := NewGoogle(GoogleConfig{
		Enabled:      true,
		ClientID:     "id",
		ClientSecret: "secret",
		Callback:     "https://app/callback",
	})
	if p == nil {
		t.Fatal("expected non-nil google provider")
	}
	if p.Name() != NameGoogle {
		t.Fatalf("name: %s", p.Name())
	}
}
