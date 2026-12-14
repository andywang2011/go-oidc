package provider

import (
	"context"
	"net/url"
	"strconv"
)

// NameWeibo is the registry key for the Weibo provider.
const NameWeibo = "weibo"

const (
	weiboAuthEndpoint  = "https://api.weibo.com/oauth2/authorize"
	weiboTokenEndpoint = "https://api.weibo.com/oauth2/access_token" //nolint:gosec // G101: a public endpoint URL, not a credential
	weiboAPIBase       = "https://api.weibo.com"
)

// weiboProvider implements OAuth2 sign-in against Sina Weibo. Weibo typically
// does not expose an email address, so Profile.Email stays empty.
type weiboProvider struct {
	cfg           WeiboConfig
	doer          Doer
	authEndpoint  string
	tokenEndpoint string
	apiBase       string
}

// NewWeibo builds a Weibo provider, or nil when disabled / missing credentials.
func NewWeibo(cfg WeiboConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	return &weiboProvider{
		cfg:           cfg,
		authEndpoint:  weiboAuthEndpoint,
		tokenEndpoint: weiboTokenEndpoint,
		apiBase:       weiboAPIBase,
	}
}

// Name returns the provider key.
func (p *weiboProvider) Name() string { return NameWeibo }

// AuthURL builds the Weibo authorize URL.
func (p *weiboProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	q := url.Values{}
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("response_type", "code")
	q.Set("state", ap.State)
	return p.authEndpoint + "?" + q.Encode(), nil
}

// Exchange trades the code for a token then loads the user profile.
func (p *weiboProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	redirect := ep.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	form := url.Values{}
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_secret", p.cfg.ClientSecret)
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirect)

	var tok struct {
		AccessToken string `json:"access_token"`
		UID         string `json:"uid"`
	}
	if _, err := postFormJSON(ctx, p.doer, p.tokenEndpoint, form, nil, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" || tok.UID == "" {
		return nil, ErrTokenExchange
	}

	var user struct {
		ID          int64  `json:"id"`
		ScreenName  string `json:"screen_name"`
		AvatarLarge string `json:"avatar_large"`
	}
	showURL := p.apiBase + "/2/users/show.json?" + url.Values{
		"access_token": {tok.AccessToken},
		"uid":          {tok.UID},
	}.Encode()
	raw, err := getJSON(ctx, p.doer, showURL, "", &user)
	if err != nil {
		return nil, err
	}
	subject := tok.UID
	if user.ID != 0 {
		subject = strconv.FormatInt(user.ID, 10)
	}
	return &Profile{
		Provider: NameWeibo,
		Subject:  subject,
		Nickname: user.ScreenName,
		Avatar:   user.AvatarLarge,
		Raw:      raw,
	}, nil
}

// VerifyNative is not supported by Weibo (web OAuth only).
func (p *weiboProvider) VerifyNative(_ context.Context, _ NativeInput) (*Profile, error) {
	return nil, ErrNotImplemented
}

// WeiboConfig configures Sina Weibo OAuth2 sign-in.
type WeiboConfig = OAuthConfig
