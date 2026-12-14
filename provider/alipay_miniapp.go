package provider

import "context"

// NameAlipayMiniApp is the registry key for this provider.
const NameAlipayMiniApp = "alipay_miniapp"

// AlipayMiniAppOAuth is the narrow port over Alipay system.oauth.token.
// Applications adapt go-alipay.API to this interface.
type AlipayMiniAppOAuth interface {
	SystemOauthToken(ctx context.Context, code string) (userID string, err error)
}

type alipayMiniAppProvider struct {
	api AlipayMiniAppOAuth
}

// NewAlipayMiniApp builds the Alipay mini program provider, or nil when disabled
// or the OAuth API is absent.
func NewAlipayMiniApp(api AlipayMiniAppOAuth, enabled bool) Provider {
	if !enabled || api == nil {
		return nil
	}
	return &alipayMiniAppProvider{api: api}
}

// Name returns the provider key.
func (p *alipayMiniAppProvider) Name() string { return NameAlipayMiniApp }

// AuthURL is unsupported: mini program login is native only.
func (p *alipayMiniAppProvider) AuthURL(_ context.Context, _ AuthParams) (string, error) {
	return "", ErrNotImplemented
}

// Exchange is unsupported: mini program login is native only.
func (p *alipayMiniAppProvider) Exchange(_ context.Context, _ string, _ ExchangeParams) (*Profile, error) {
	return nil, ErrNotImplemented
}

// VerifyNative exchanges the auth_code (NativeInput.Code) for a profile.
func (p *alipayMiniAppProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.Code == "" {
		return nil, ErrNotImplemented
	}
	userID, err := p.api.SystemOauthToken(ctx, in.Code)
	if err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, ErrNotImplemented
	}
	return &Profile{
		Provider:       NameAlipayMiniApp,
		ProviderFamily: FamilyAlipay,
		Subject:        userID,
		LinkKey:        userID,
		Raw: map[string]any{
			"user_id": userID,
		},
	}, nil
}
