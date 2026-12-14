// Package provider defines the external OAuth / OIDC identity-provider port and
// its concrete implementations (Google, Apple, GitHub, WeChat, Weibo, X).
//
// Providers are stateless adapters over third-party endpoints. The service layer
// drives them through the Provider interface and never talks to an IdP directly,
// keeping strict controller → service → repository layering intact.
package provider

import (
	"context"
	"errors"
	"time"

	"github.com/andywang2011/go-httplib"
	oidc "github.com/andywang2011/go-oidc"
)

// ErrNotImplemented is returned by a provider for a flow it does not support
// (for example a native mobile SDK login on a web-only provider).
var ErrNotImplemented = errors.New("provider: flow not implemented")

// ErrTokenExchange is returned when the identity provider answered but gave
// no usable token or user (a rejected, expired or replayed authorization code).
// It is a failed login, not an unsupported flow: do not map it to "not implemented".
var ErrTokenExchange = errors.New("provider: token exchange failed")

// ErrProviderNotFound is returned by Registry.Get for an unknown or disabled provider.
var ErrProviderNotFound = errors.New("provider: not found or disabled")

// Doer performs HTTP requests; *http.Client satisfies it and tests inject a stub.
// It is the same type as oidc.HTTPDoer, so one client serves both packages.
type Doer = oidc.HTTPDoer

// DefaultHTTPTimeout is the timeout of the default outbound HTTP client.
const DefaultHTTPTimeout = 10 * time.Second

// defaultDoer is SSRF-safe (see the oidc package's default client); a Doer passed
// explicitly is used as is.
var defaultDoer Doer = httplib.NewSafeClient(httplib.SafeConfig{}, httplib.WithTimeout(DefaultHTTPTimeout))

func resolveDoer(d Doer) Doer {
	if d != nil {
		return d
	}
	return defaultDoer
}

// Provider is the port over a single external identity provider.
type Provider interface {
	// Name returns the stable provider key (for example "google").
	Name() string
	// AuthURL builds the browser redirect URL that starts the authorization flow.
	AuthURL(ctx context.Context, p AuthParams) (string, error)
	// Exchange trades an authorization code for a verified user profile.
	Exchange(ctx context.Context, code string, p ExchangeParams) (*Profile, error)
	// VerifyNative verifies a native-app credential (id_token or code) and returns the profile.
	VerifyNative(ctx context.Context, in NativeInput) (*Profile, error)
}

// AuthParams carries the per-request values needed to build an authorization URL.
type AuthParams struct {
	// State is the anti-CSRF token echoed back on the callback.
	State string
	// Nonce binds the ID token to this authentication request (OIDC).
	Nonce string
	// CodeChallenge is the PKCE S256 challenge derived from the code verifier.
	CodeChallenge string
	// RedirectURI overrides the configured callback when non-empty.
	RedirectURI string
}

// ExchangeParams carries the per-request values needed to redeem a code.
type ExchangeParams struct {
	// CodeVerifier is the PKCE verifier matching the earlier challenge.
	CodeVerifier string
	// Nonce must match the value embedded in the returned ID token (OIDC).
	Nonce string
	// RedirectURI must match the one used during authorization when non-empty.
	RedirectURI string
}

// NativeInput carries a credential obtained by a native mobile SDK.
type NativeInput struct {
	// IDToken is a provider-signed OIDC ID token (Google/Apple native sign-in).
	IDToken string
	// Code is an authorization code returned by a native SDK (WeChat mobile,
	// mini program js_code, Apple authorization_code).
	Code string
	// Nonce binds the native ID token to the request when present.
	Nonce string
	// AppKey identifies the mini program tenant for WeChat jscode2session.
	AppKey string
	// AccessToken is a native SDK access token (Facebook limited login).
	AccessToken string
	// UserJSON is the first-login user payload (Apple form_post "user" field).
	UserJSON string
}

// Profile is the normalized user identity returned by every provider.
type Profile struct {
	// Provider is the provider key that produced this profile.
	Provider string
	// ProviderFamily groups providers that can merge via LinkKey (e.g. "wechat",
	// "apple", "facebook"). Defaults to Provider when empty.
	ProviderFamily string
	// LinkKey is the cross-app stable merge key (WeChat unionid, Facebook
	// token_for_business, ...). Identities sharing (ProviderFamily, LinkKey) are
	// merged onto the same member.
	LinkKey string
	// Subject is the provider-scoped unique user id (OIDC sub / open id).
	Subject string
	// Email is the user's email address when the provider exposes it.
	Email string
	// EmailVerified indicates whether the provider verified the email.
	EmailVerified bool
	// Nickname is the display name when available.
	Nickname string
	// Avatar is a profile picture URL when available.
	Avatar string
	// Raw holds non-secret decoded provider claims for auditing / debugging.
	// Provider secrets (such as session_key or refresh tokens) are placed in
	// Credentials instead and must never be added to Raw.
	Raw map[string]any
	// Credentials holds sensitive provider-issued credentials excluded from Raw
	// and JSON marshaling so callers can persist them encrypted.
	Credentials *ProfileCredentials `json:"-"`
}

// ProfileCredentials carries sensitive provider-issued credentials (such as a
// mini-program session_key or an Apple refresh_token) in a dedicated side
// channel separate from Profile.Raw. All fields are tagged `json:"-"` and
// masked when formatted so secrets do not leak into serialized profiles or logs.
type ProfileCredentials struct {
	// SessionKey is the mini-program session_key returned by jscode2session.
	SessionKey string `json:"-"`
	// RefreshToken is the provider refresh token (e.g. Apple revocation token).
	RefreshToken string `json:"-"`
}

// String masks sensitive credentials when formatted with %s or %v.
func (c ProfileCredentials) String() string { return "[REDACTED]" }

// GoString masks sensitive credentials when formatted with %#v.
func (c ProfileCredentials) GoString() string { return "ProfileCredentials{[REDACTED]}" }
