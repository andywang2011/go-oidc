package provider

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// NameWeCom is the registry key for WeCom CorpApp QR login.
const NameWeCom = "wecom"

const (
	wecomAuthEndpoint  = "https://login.work.weixin.qq.com/wwlogin/sso/login"
	wecomTokenEndpoint = "https://qyapi.weixin.qq.com/cgi-bin/gettoken" //nolint:gosec // G101: a public endpoint URL, not a credential
	wecomUserEndpoint  = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo"
)

type wecomProvider struct {
	cfg  WeComConfig
	doer Doer
}

// NewWeCom builds a WeCom provider, or nil when disabled / incomplete.
func NewWeCom(cfg WeComConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	return &wecomProvider{cfg: cfg}
}

func (p *wecomProvider) Name() string { return NameWeCom }

func (p *wecomProvider) AuthURL(_ context.Context, ap AuthParams) (string, error) {
	redirect := ap.RedirectURI
	if redirect == "" {
		redirect = p.cfg.Callback
	}
	agentID, _ := strconv.Atoi(p.cfg.AgentID)
	q := url.Values{}
	q.Set("login_type", "CorpApp")
	q.Set("appid", p.cfg.CorpID)
	q.Set("agentid", strconv.Itoa(agentID))
	q.Set("redirect_uri", redirect)
	q.Set("state", ap.State)
	return wecomAuthEndpoint + "?" + q.Encode(), nil
}

func (p *wecomProvider) Exchange(ctx context.Context, code string, _ ExchangeParams) (*Profile, error) {
	tokenForm := url.Values{}
	tokenForm.Set("corpid", p.cfg.CorpID)
	tokenForm.Set("corpsecret", p.cfg.Secret)
	var tok struct {
		AccessToken string `json:"access_token"`
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
	}
	// WeCom documents gettoken as GET; transport errors are redacted by getJSON.
	if _, err := getJSON(ctx, p.doer, wecomTokenEndpoint+"?"+tokenForm.Encode(), "", &tok); err != nil {
		return nil, err
	}
	if tok.ErrCode != 0 || tok.AccessToken == "" {
		return nil, fmt.Errorf("wecom: gettoken error %d: %s", tok.ErrCode, tok.ErrMsg)
	}
	userURL := wecomUserEndpoint + "?" + url.Values{
		"access_token": {tok.AccessToken},
		"code":         {code},
	}.Encode()
	var user struct {
		UserID  string `json:"userid"`
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if _, err := getJSON(ctx, p.doer, userURL, "", &user); err != nil {
		return nil, err
	}
	if user.ErrCode != 0 || user.UserID == "" {
		return nil, fmt.Errorf("wecom: getuserinfo error %d: %s", user.ErrCode, user.ErrMsg)
	}
	return &Profile{
		Provider:       NameWeCom,
		ProviderFamily: FamilyWeCom,
		Subject:        user.UserID,
	}, nil
}

func (p *wecomProvider) VerifyNative(context.Context, NativeInput) (*Profile, error) {
	return nil, ErrNotImplemented
}

// WeComConfig configures WeCom CorpApp QR login.
type WeComConfig struct {
	Enabled  bool
	CorpID   string
	AgentID  string
	Secret   string
	Callback string
}

// Valid reports whether WeCom is enabled with minimum credentials.
func (c WeComConfig) Valid() bool {
	return c.Enabled && c.CorpID != "" && c.AgentID != "" && c.Secret != "" && c.Callback != ""
}
