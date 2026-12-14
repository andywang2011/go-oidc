package oidc

import (
	"context"
	"testing"
)

func TestAppleClientSecretNeedsIdentifiers(t *testing.T) {
	if _, err := NewAppleClientSecretGenerator(AppleClientSecretParams{}).ClientSecret(context.Background()); err == nil {
		t.Fatal("empty params must fail")
	}
}
