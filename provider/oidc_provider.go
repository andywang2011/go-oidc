package provider

import (
	"context"

	oidc "github.com/andywang2011/go-oidc"
)

// oidcProvider adapts a go-oidc Client to the Provider port. It backs the Google,
// Microsoft and generic OIDC providers, which differ only in client construction.
type oidcProvider struct {
	name   string
	client oidc.Client
}

// Name returns the provider key.
func (p *oidcProvider) Name() string { return p.name }

// AuthURL builds the authorization URL with PKCE S256 and nonce.
func (p *oidcProvider) AuthURL(ctx context.Context, ap AuthParams) (string, error) {
	return p.client.AuthURL(ctx, ap.State, ap.Nonce, ap.CodeChallenge)
}

// Exchange redeems the code, then verifies the returned ID token into a Profile.
func (p *oidcProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	idToken, _, err := p.client.Exchange(ctx, code, ep.CodeVerifier)
	if err != nil {
		return nil, err
	}
	claims, err := p.client.VerifyIDToken(ctx, idToken, ep.Nonce)
	if err != nil {
		return nil, err
	}
	return p.profileFromClaims(claims), nil
}

// VerifyNative verifies a provider-signed ID token from a native sign-in SDK.
func (p *oidcProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.IDToken == "" {
		return nil, ErrNotImplemented
	}
	claims, err := p.client.VerifyIDToken(ctx, in.IDToken, in.Nonce)
	if err != nil {
		return nil, err
	}
	return p.profileFromClaims(claims), nil
}

func (p *oidcProvider) profileFromClaims(c *oidc.Claims) *Profile {
	return &Profile{
		Provider:       p.name,
		ProviderFamily: p.name,
		Subject:        c.Sub,
		Email:          c.Email,
		EmailVerified:  c.EmailVerified,
		Nickname:       c.Name,
		Avatar:         c.Picture,
		Raw: map[string]any{
			"sub":            c.Sub,
			"email":          c.Email,
			"email_verified": c.EmailVerified,
			"name":           c.Name,
			"picture":        c.Picture,
		},
	}
}
