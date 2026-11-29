package provider

import (
	"context"
	"strings"

	oidc "github.com/andywang2011/go-oidc"
)

// NewOIDCGeneric builds a discovery-based OIDC provider from OIDCConfig.
// For microsoft, Tenant is folded into the issuer when Issuer is empty.
func NewOIDCGeneric(name string, cfg OIDCConfig) Provider {
	issuer := cfg.Issuer
	if issuer == "" && strings.EqualFold(name, NameMicrosoft) && cfg.Tenant != "" {
		issuer = "https://login.microsoftonline.com/" + cfg.Tenant + "/v2.0"
	}
	if !cfg.Enabled || name == "" || issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.Callback == "" {
		return nil
	}
	client, err := oidc.NewClient(oidc.Config{
		Issuer:       issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURI:  cfg.Callback,
	})
	if err != nil {
		return nil
	}
	return &genericOIDC{name: name, client: client}
}

type genericOIDC struct {
	name   string
	client oidc.Client
}

func (p *genericOIDC) Name() string { return p.name }

func (p *genericOIDC) AuthURL(ctx context.Context, ap AuthParams) (string, error) {
	return p.client.AuthURL(ctx, ap.State, ap.Nonce, ap.CodeChallenge)
}

func (p *genericOIDC) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	idToken, _, err := p.client.Exchange(ctx, code, ep.CodeVerifier)
	if err != nil {
		return nil, err
	}
	claims, err := p.client.VerifyIDToken(ctx, idToken, ep.Nonce)
	if err != nil {
		return nil, err
	}
	return &Profile{
		Provider:       p.name,
		ProviderFamily: p.name,
		Subject:        claims.Sub,
		Email:          claims.Email,
		EmailVerified:  claims.EmailVerified,
		Nickname:       claims.Name,
		Avatar:         claims.Picture,
	}, nil
}

func (p *genericOIDC) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.IDToken == "" {
		return nil, ErrNotImplemented
	}
	claims, err := p.client.VerifyIDToken(ctx, in.IDToken, in.Nonce)
	if err != nil {
		return nil, err
	}
	return &Profile{
		Provider:       p.name,
		ProviderFamily: p.name,
		Subject:        claims.Sub,
		Email:          claims.Email,
		EmailVerified:  claims.EmailVerified,
		Nickname:       claims.Name,
		Avatar:         claims.Picture,
	}, nil
}
