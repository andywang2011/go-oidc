package provider

import (
	"context"
	"fmt"
	"net/url"
)

// NameWeChat is the registry key for the WeChat provider.
const NameWeChat = "wechat"

const (
	wechatAuthEndpoint     = "https://open.weixin.qq.com/connect/qrconnect"
	wechatTokenEndpoint    = "https://api.weixin.qq.com/sns/oauth2/access_token" //nolint:gosec // G101: a public endpoint URL, not a credential
	wechatUserInfoEndpoint = "https://api.weixin.qq.com/sns/userinfo"
)

// wechatProvider implements WeChat open-platform (website qrconnect) sign-in.
//
// The UnionID is critical: it is the stable cross-app identifier under one open
// platform account and is what links a WeChat website login to the same member
// across the mini-program and mobile apps.
type wechatProvider struct {
	cfg              WeChatConfig
	doer             Doer
	authEndpoint     string
	tokenEndpoint    string
	userInfoEndpoint string
}

// NewWeChat builds a WeChat provider, or nil when disabled / missing credentials.
func NewWeChat(cfg WeChatConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	return &wechatProvider{
		cfg:              cfg,
		authEndpoint:     wechatAuthEndpoint,
		tokenEndpoint:    wechatTokenEndpoint,
		userInfoEndpoint: wechatUserInfoEndpoint,
	}
}

// Name returns the provider key.
func (p *wechatProvider) Name() string { return NameWeChat }

// AuthURL builds the WeChat qrconnect URL. WeChat requires the #wechat_redirect
// fragment to be appended verbatim.
func (p *wechatProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	q := url.Values{}
	q.Set("appid", p.cfg.AppID)
	q.Set("redirect_uri", redirect)
	q.Set("response_type", "code")
	q.Set("scope", "snsapi_login")
	q.Set("state", ap.State)
	return p.authEndpoint + "?" + q.Encode() + "#wechat_redirect", nil
}

// Exchange trades the website code for a profile.
func (p *wechatProvider) Exchange(ctx context.Context, code string, _ ExchangeParams) (*Profile, error) {
	return p.resolve(ctx, code)
}

// VerifyNative resolves a mobile-SDK authorization code via the same token
// endpoint, returning the same normalized profile (UnionID included).
func (p *wechatProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.Code == "" {
		return nil, ErrNotImplemented
	}
	return p.resolve(ctx, in.Code)
}

func (p *wechatProvider) resolve(ctx context.Context, code string) (*Profile, error) {
	tokenForm := url.Values{}
	tokenForm.Set("appid", p.cfg.AppID)
	tokenForm.Set("secret", p.cfg.AppSecret)
	tokenForm.Set("code", code)
	tokenForm.Set("grant_type", "authorization_code")

	var tok struct {
		AccessToken string `json:"access_token"`
		OpenID      string `json:"openid"`
		UnionID     string `json:"unionid"`
		Scope       string `json:"scope"`
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
	}
	// WeChat documents this call as GET; transport errors are redacted by getJSON.
	if _, err := getJSON(ctx, p.doer, p.tokenEndpoint+"?"+tokenForm.Encode(), "", &tok); err != nil {
		return nil, err
	}
	if tok.ErrCode != 0 {
		return nil, fmt.Errorf("wechat: token error %d: %s", tok.ErrCode, tok.ErrMsg)
	}
	if tok.AccessToken == "" || tok.OpenID == "" {
		return nil, ErrTokenExchange
	}

	infoURL := p.userInfoEndpoint + "?" + url.Values{
		"access_token": {tok.AccessToken},
		"openid":       {tok.OpenID},
		"lang":         {"en"},
	}.Encode()
	var info struct {
		OpenID     string `json:"openid"`
		Nickname   string `json:"nickname"`
		HeadImgURL string `json:"headimgurl"`
		UnionID    string `json:"unionid"`
		ErrCode    int    `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
	}
	raw, err := getJSON(ctx, p.doer, infoURL, "", &info)
	if err != nil {
		return nil, err
	}
	if info.ErrCode != 0 {
		return nil, fmt.Errorf("wechat: userinfo error %d: %s", info.ErrCode, info.ErrMsg)
	}
	union := firstNonEmpty(tok.UnionID, info.UnionID)
	return &Profile{
		Provider:       NameWeChat,
		ProviderFamily: FamilyWeChat,
		Subject:        tok.OpenID,
		LinkKey:        union,
		Nickname:       info.Nickname,
		Avatar:         info.HeadImgURL,
		Raw:            raw,
	}, nil
}

// WeChatConfig configures WeChat open-platform website sign-in.
type WeChatConfig struct {
	Enabled   bool
	AppID     string
	AppSecret string
	Callback  string
}

// Valid reports whether WeChat is enabled with minimum credentials.
func (c WeChatConfig) Valid() bool {
	return c.Enabled && c.AppID != "" && c.AppSecret != "" && c.Callback != ""
}
