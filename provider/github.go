package provider

import (
	"context"
	"net/url"
	"strconv"
)

// NameGitHub is the registry key for the GitHub provider.
const NameGitHub = "github"

const (
	githubAuthEndpoint  = "https://github.com/login/oauth/authorize"
	githubTokenEndpoint = "https://github.com/login/oauth/access_token" //nolint:gosec // G101: a public endpoint URL, not a credential
	githubAPIBase       = "https://api.github.com"
)

// githubProvider implements OAuth2 sign-in against GitHub.
type githubProvider struct {
	cfg           GitHubConfig
	doer          Doer
	authEndpoint  string
	tokenEndpoint string
	apiBase       string
}

// NewGitHub builds a GitHub provider, or nil when disabled / missing credentials.
func NewGitHub(cfg GitHubConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	return &githubProvider{
		cfg:           cfg,
		authEndpoint:  githubAuthEndpoint,
		tokenEndpoint: githubTokenEndpoint,
		apiBase:       githubAPIBase,
	}
}

// Name returns the provider key.
func (p *githubProvider) Name() string { return NameGitHub }

// AuthURL builds the GitHub authorize URL.
func (p *githubProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	q := url.Values{}
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", "read:user user:email")
	q.Set("state", ap.State)
	return p.authEndpoint + "?" + q.Encode(), nil
}

type githubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url"`
	Email     string `json:"email"`
}

type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

// Exchange trades the code for a token and loads the user profile and emails.
func (p *githubProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	redirect := ep.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	form := url.Values{}
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_secret", p.cfg.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirect)

	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if _, err := postFormJSON(ctx, p.doer, p.tokenEndpoint, form, nil, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, ErrTokenExchange
	}
	return p.profile(ctx, tok.AccessToken)
}

// VerifyNative is not supported by GitHub (web OAuth only).
func (p *githubProvider) VerifyNative(_ context.Context, _ NativeInput) (*Profile, error) {
	return nil, ErrNotImplemented
}

func (p *githubProvider) profile(ctx context.Context, accessToken string) (*Profile, error) {
	var user githubUser
	raw, err := getJSON(ctx, p.doer, p.apiBase+"/user", accessToken, &user)
	if err != nil {
		return nil, err
	}
	if user.ID == 0 {
		return nil, ErrTokenExchange // an error document, not a user
	}
	email, verified := user.Email, false
	var emails []githubEmail
	if _, eerr := getJSON(ctx, p.doer, p.apiBase+"/user/emails", accessToken, &emails); eerr == nil {
		for _, e := range emails {
			if e.Primary {
				email, verified = e.Email, e.Verified
				break
			}
		}
	}
	return &Profile{
		Provider:      NameGitHub,
		Subject:       strconv.FormatInt(user.ID, 10),
		Email:         email,
		EmailVerified: verified,
		Nickname:      firstNonEmpty(user.Name, user.Login),
		Avatar:        user.AvatarURL,
		Raw:           raw,
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// GitHubConfig configures GitHub OAuth2 sign-in.
type GitHubConfig = OAuthConfig
