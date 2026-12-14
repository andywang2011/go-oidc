package provider

import "context"

// NameWeChatMiniApp is the registry key for this provider.
const NameWeChatMiniApp = "wechat_miniapp"

// WeChatMiniAppSession is the narrow port over WeChat jscode2session.
// Applications adapt go-wechat/login.API to this interface.
type WeChatMiniAppSession interface {
	Jscode2session(ctx context.Context, appKey, code string) (openid, unionid, sessionKey string, err error)
}

// wechatMiniAppProvider implements WeChat mini program native login.
type wechatMiniAppProvider struct {
	api WeChatMiniAppSession
}

// NewWeChatMiniApp builds the WeChat mini program provider, or nil when disabled
// or the session API is absent.
func NewWeChatMiniApp(api WeChatMiniAppSession, enabled bool) Provider {
	if !enabled || api == nil {
		return nil
	}
	return &wechatMiniAppProvider{api: api}
}

// Name returns the provider key.
func (p *wechatMiniAppProvider) Name() string { return NameWeChatMiniApp }

// AuthURL is unsupported: mini program login is native only.
func (p *wechatMiniAppProvider) AuthURL(_ context.Context, _ AuthParams) (string, error) {
	return "", ErrNotImplemented
}

// Exchange is unsupported: mini program login is native only.
func (p *wechatMiniAppProvider) Exchange(_ context.Context, _ string, _ ExchangeParams) (*Profile, error) {
	return nil, ErrNotImplemented
}

// VerifyNative exchanges the js_code (NativeInput.Code) for a profile.
func (p *wechatMiniAppProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.Code == "" || in.AppKey == "" {
		return nil, ErrNotImplemented
	}
	openid, unionid, sessionKey, err := p.api.Jscode2session(ctx, in.AppKey, in.Code)
	if err != nil {
		return nil, err
	}
	if openid == "" {
		return nil, ErrNotImplemented
	}
	var creds *ProfileCredentials
	if sessionKey != "" {
		creds = &ProfileCredentials{SessionKey: sessionKey}
	}
	return &Profile{
		Provider:       NameWeChatMiniApp,
		ProviderFamily: FamilyWeChat,
		Subject:        openid,
		LinkKey:        unionid,
		Raw: map[string]any{
			"openid":  openid,
			"unionid": unionid,
		},
		Credentials: creds,
	}, nil
}
