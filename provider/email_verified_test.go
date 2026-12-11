package provider

import (
	"context"
	"testing"

	oidc "github.com/andywang2011/go-oidc"
)

type claimsClient struct {
	oidc.Client
	claims oidc.Claims
}

func (c claimsClient) VerifyIDToken(context.Context, string, string) (*oidc.Claims, error) {
	claims := c.claims
	return &claims, nil
}

// S-104: account linking trusts EmailVerified, so a generic OIDC provider (also
// Google and Microsoft) passes the claim through and never assumes it.
func TestS104_GenericOIDCEmailVerified(t *testing.T) {
	for _, verified := range []bool{false, true} {
		p := &genericOIDC{name: "x", client: claimsClient{claims: oidc.Claims{Sub: "s", Email: "a@example.com", EmailVerified: verified}}}
		prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "t", Nonce: "n"})
		if err != nil || prof.EmailVerified != verified {
			t.Fatalf("verified=%v: %+v %v", verified, prof, err)
		}
	}
}
