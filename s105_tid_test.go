package oidc

import "testing"

// S-105: a Microsoft tenant id is a GUID; anything else is rejected.
func TestS105_MicrosoftTenantIDMustBeGUID(t *testing.T) {
	const common = "https://login.microsoftonline.com/common/v2.0"
	for tid, want := range map[string]bool{
		"11111111-2222-3333-4444-555555555555": true,
		"ABCDEF01-2222-3333-4444-555555555555": true,
		"contoso.onmicrosoft.com":              false,
		"..":                                   false,
		"11111111222233334444555555555555":     false,
		"11111111-2222-3333-4444-55555555555g": false,
	} {
		claims := &idTokenClaims{Tid: tid}
		claims.Issuer = "https://login.microsoftonline.com/" + tid + "/v2.0"
		if got := tokenIssuerOK(common, claims); got != want {
			t.Errorf("tid %q accepted=%v, want %v", tid, got, want)
		}
	}
}
