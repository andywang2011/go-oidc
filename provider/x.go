package provider

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
)

// NameX is the registry key for the X (Twitter) provider. It doubles as a
// worked example of adding a new OAuth2 PKCE provider.
const NameX = "x"

const (
	xAuthEndpoint  = "https://twitter.com/i/oauth2/authorize"
	xTokenEndpoint = "https://api.twitter.com/2/oauth2/token" //nolint:gosec // G101: a public endpoint URL, not a credential
	xAPIBase       = "https://api.twitter.com"
)

// xProvider implements OAuth2 PKCE sign-in against X (Twitter). X does not return
// an email through the public v2 API, so Profile.Email stays empty.
type xProvider struct {
	cfg           XConfig
	doer          Doer
	authEndpoint  string
	tokenEndpoint string
	apiBase       string
}

// NewX builds an X provider, or nil when disabled / missing credentials.
func NewX(cfg XConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	return &xProvider{
		cfg:           cfg,
		authEndpoint:  xAuthEndpoint,
		tokenEndpoint: xTokenEndpoint,
		apiBase:       xAPIBase,
	}
}

// Name returns the provider key.
func (p *xProvider) Name() string { return NameX }

// AuthURL builds the X authorize URL with PKCE S256.
func (p *xProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", "tweet.read users.read")
	q.Set("state", ap.State)
	q.Set("code_challenge", ap.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	return p.authEndpoint + "?" + q.Encode(), nil
}

// Exchange trades the code (with PKCE verifier) for a token then loads the user.
func (p *xProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	redirect := ep.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirect)
	form.Set("client_id", p.cfg.ClientID)
	form.Set("code_verifier", ep.CodeVerifier)

	header := http.Header{}
	if p.cfg.ClientSecret != "" {
		basic := base64.StdEncoding.EncodeToString([]byte(p.cfg.ClientID + ":" + p.cfg.ClientSecret))
		header.Set("Authorization", "Basic "+basic)
	}

	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if _, err := postFormJSON(ctx, p.doer, p.tokenEndpoint, form, header, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, ErrTokenExchange
	}

	var me struct {
		Data struct {
			ID              string `json:"id"`
			Name            string `json:"name"`
			Username        string `json:"username"`
			ProfileImageURL string `json:"profile_image_url"`
		} `json:"data"`
	}
	meURL := p.apiBase + "/2/users/me?user.fields=profile_image_url"
	raw, err := getJSON(ctx, p.doer, meURL, tok.AccessToken, &me)
	if err != nil {
		return nil, err
	}
	return &Profile{
		Provider: NameX,
		Subject:  me.Data.ID,
		Nickname: firstNonEmpty(me.Data.Name, me.Data.Username),
		Avatar:   me.Data.ProfileImageURL,
		Raw:      raw,
	}, nil
}

// VerifyNative is not supported by X (web OAuth only).
func (p *xProvider) VerifyNative(_ context.Context, _ NativeInput) (*Profile, error) {
	return nil, ErrNotImplemented
}

// XConfig configures X (Twitter) OAuth2 PKCE sign-in.
type XConfig struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	Callback     string
}

// Valid reports whether X is enabled with minimum credentials.
func (c XConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.Callback != ""
}
