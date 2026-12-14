package provider

import (
	"context"
	"fmt"
	"net/url"
)

// NameFacebook is the registry key for this provider.
const NameFacebook = "facebook"

const (
	facebookDefaultGraphVer = "v19.0"
	facebookDialogBase      = "https://www.facebook.com"
	facebookGraphBase       = "https://graph.facebook.com"
)

// facebookProvider implements Facebook Login over OAuth2 (web code flow) and
// native access_token login. Every access token is validated with debug_token
// against the configured app id before the profile is trusted.
//
// Facebook emails are self-asserted, so Profile.EmailVerified is always false;
// email-based account merge therefore requires an explicit bind.
// token_for_business is an optional stable cross-app id used as LinkKey.
type facebookProvider struct {
	cfg        FacebookConfig
	doer       Doer
	graphVer   string
	dialogBase string
	graphBase  string
}

// NewFacebook builds a Facebook provider, or nil when disabled / missing creds.
func NewFacebook(cfg FacebookConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	ver := cfg.GraphAPIVer
	if ver == "" {
		ver = facebookDefaultGraphVer
	}
	return &facebookProvider{
		cfg:        cfg,
		graphVer:   ver,
		dialogBase: facebookDialogBase,
		graphBase:  facebookGraphBase,
	}
}

// Name returns the provider key.
func (p *facebookProvider) Name() string { return NameFacebook }

// AuthURL builds the Facebook login dialog URL.
func (p *facebookProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	q := url.Values{}
	q.Set("client_id", p.cfg.AppID)
	q.Set("redirect_uri", redirect)
	q.Set("response_type", "code")
	q.Set("scope", "public_profile,email")
	q.Set("state", ap.State)
	return fmt.Sprintf("%s/%s/dialog/oauth?%s", p.dialogBase, p.graphVer, q.Encode()), nil
}

// Exchange trades the web code for an access token, validates it, loads /me.
func (p *facebookProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	redirect := ep.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	tokenURL := fmt.Sprintf("%s/%s/oauth/access_token", p.graphBase, p.graphVer)
	tokenForm := url.Values{}
	tokenForm.Set("client_id", p.cfg.AppID)
	tokenForm.Set("client_secret", p.cfg.AppSecret)
	tokenForm.Set("redirect_uri", redirect)
	tokenForm.Set("code", code)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if _, err := postFormJSON(ctx, p.doer, tokenURL, tokenForm, nil, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, ErrTokenExchange
	}
	return p.verifyAndProfile(ctx, tok.AccessToken)
}

// VerifyNative validates a native SDK access token and loads /me.
func (p *facebookProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	token := firstNonEmpty(in.AccessToken, in.Code)
	if token == "" {
		return nil, ErrNotImplemented
	}
	return p.verifyAndProfile(ctx, token)
}

// verifyAndProfile runs debug_token then fetches the user profile.
func (p *facebookProvider) verifyAndProfile(ctx context.Context, accessToken string) (*Profile, error) {
	if err := p.debugToken(ctx, accessToken); err != nil {
		return nil, err
	}
	meURL := fmt.Sprintf("%s/%s/me?%s", p.graphBase, p.graphVer, url.Values{
		"fields":       {"id,name,email,picture,token_for_business"},
		"access_token": {accessToken},
	}.Encode())
	var me struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Email   string `json:"email"`
		Picture struct {
			Data struct {
				URL string `json:"url"`
			} `json:"data"`
		} `json:"picture"`
		TokenForBusiness string `json:"token_for_business"`
	}
	raw, err := getJSON(ctx, p.doer, meURL, "", &me)
	if err != nil {
		return nil, err
	}
	if me.ID == "" {
		return nil, ErrTokenExchange
	}
	return &Profile{
		Provider:       NameFacebook,
		ProviderFamily: FamilyFacebook,
		Subject:        me.ID,
		LinkKey:        me.TokenForBusiness,
		Email:          me.Email,
		EmailVerified:  false, // Facebook emails are self-asserted.
		Nickname:       me.Name,
		Avatar:         me.Picture.Data.URL,
		Raw:            raw,
	}, nil
}

// debugToken verifies the access token belongs to this app and is valid.
func (p *facebookProvider) debugToken(ctx context.Context, accessToken string) error {
	dbgURL := fmt.Sprintf("%s/debug_token", p.graphBase)
	dbgForm := url.Values{}
	dbgForm.Set("input_token", accessToken)
	dbgForm.Set("access_token", p.cfg.AppID+"|"+p.cfg.AppSecret)
	var dbg struct {
		Data struct {
			AppID   string `json:"app_id"`
			IsValid bool   `json:"is_valid"`
			UserID  string `json:"user_id"`
		} `json:"data"`
	}
	if _, err := postFormJSON(ctx, p.doer, dbgURL, dbgForm, nil, &dbg); err != nil {
		return err
	}
	if !dbg.Data.IsValid {
		return fmt.Errorf("facebook: token is not valid")
	}
	if dbg.Data.AppID != p.cfg.AppID {
		return fmt.Errorf("facebook: token app_id mismatch")
	}
	return nil
}

// FacebookConfig configures Facebook Login.
type FacebookConfig struct {
	Enabled     bool
	AppID       string
	AppSecret   string
	Callback    string
	GraphAPIVer string
}

// Valid reports whether Facebook is enabled with minimum credentials.
func (c FacebookConfig) Valid() bool {
	return c.Enabled && c.AppID != "" && c.AppSecret != "" && c.Callback != ""
}
