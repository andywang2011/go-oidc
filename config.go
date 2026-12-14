package oidc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DefaultJWKSCacheTTL is how long fetched JWKS keys are cached.
const DefaultJWKSCacheTTL = time.Hour

// DefaultJWKSMinRefreshInterval is the default cooldown between refreshes forced
// by unknown key IDs, and between retries while the JWKS endpoint is failing.
const DefaultJWKSMinRefreshInterval = 30 * time.Second

// DefaultJWKSMaxStale is how long past their TTL cached keys stay usable by
// default when they cannot be refreshed.
const DefaultJWKSMaxStale = time.Hour

// ErrNonceRequired is returned when the expected nonce is empty or absent from the ID token.
var ErrNonceRequired = errors.New("oidc: nonce is required")

const (
	// IssuerGoogle is the Google OIDC issuer.
	// Doc: https://developers.google.com/identity/openid-connect/openid-connect
	IssuerGoogle = "https://accounts.google.com"

	// IssuerApple is the Apple Sign In OIDC issuer.
	// Doc: https://developer.apple.com/documentation/signinwithapple/sign-in-with-apple-rest-api
	IssuerApple = "https://appleid.apple.com"
)

var defaultScopes = []string{"openid", "profile", "email"}

// ClientSecretProvider supplies a dynamic OAuth client_secret (for example Apple ES256 JWT).
type ClientSecretProvider interface {
	// ClientSecret returns a client_secret valid at request time.
	ClientSecret(ctx context.Context) (string, error)
}

// Config holds OIDC client settings for the authorization code flow with PKCE.
type Config struct {
	// ClientID is the OAuth 2.0 client identifier.
	ClientID string
	// ClientSecret is the static client secret; leave empty for public PKCE clients.
	ClientSecret string
	// Issuer is the OIDC issuer URL (used for discovery and ID token validation).
	Issuer string
	// RedirectURI is the registered OAuth redirect URI.
	RedirectURI string
	// Scopes requested during authorization; defaults to openid, profile, email when empty.
	Scopes []string
	// TenantID is the Azure AD tenant for Microsoft preset (defaults to "common" when empty).
	TenantID string
	// HTTPClient performs discovery, JWKS, and token HTTP calls; nil uses an SSRF-safe client with a 10s timeout (an injected client is used as is, without those protections).
	HTTPClient HTTPDoer
	// ClientSecretProvider supplies client_secret when ClientSecret is empty (Apple Sign In).
	ClientSecretProvider ClientSecretProvider
	// JWKSCacheTTL controls how long JWKS keys are cached; zero uses DefaultJWKSCacheTTL.
	JWKSCacheTTL time.Duration
	// JWKSMinRefreshInterval is the cooldown after a refresh that did not yield
	// the requested kid (or failed); zero uses DefaultJWKSMinRefreshInterval and
	// a negative value disables the cooldown. A newly rotated key can be rejected
	// for up to this long.
	JWKSMinRefreshInterval time.Duration
	// JWKSMaxStale is how long expired keys remain usable while refreshing fails;
	// zero uses DefaultJWKSMaxStale and a negative value rejects expired keys.
	JWKSMaxStale time.Duration
	// OnJWKSRefreshError is called for every failed JWKS refresh; servingStale
	// reports that expired keys are being used. It must not block. When nil the
	// failure is logged with slog at warn level.
	OnJWKSRefreshError func(ctx context.Context, err error, servingStale bool)
	// DiscoveryURL overrides the well-known configuration URL (for httptest).
	DiscoveryURL string
}

// ConfigDefault returns a Config with default scopes.
func ConfigDefault() Config {
	return Config{Scopes: append([]string(nil), defaultScopes...)}
}

// Validate checks required fields for NewClient.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ClientID) == "" {
		return errors.New("oidc client id is not set")
	}
	if strings.TrimSpace(c.Issuer) == "" && strings.TrimSpace(c.DiscoveryURL) == "" {
		return errors.New("oidc issuer or discovery url is not set")
	}
	if strings.TrimSpace(c.RedirectURI) == "" {
		return errors.New("oidc redirect uri is not set")
	}
	if iss := strings.TrimSpace(c.Issuer); iss != "" {
		if _, err := requireSecureURL(iss, "issuer"); err != nil {
			return err
		}
	}
	if len(c.Scopes) > 0 && !slices.Contains(c.Scopes, "openid") {
		return errors.New("oidc scopes must include openid")
	}
	if c.JWKSCacheTTL < 0 {
		return errors.New("oidc jwks cache ttl must not be negative")
	}
	return nil
}

func (c Config) resolvedScopes() []string {
	if len(c.Scopes) == 0 {
		return append([]string(nil), defaultScopes...)
	}
	return append([]string(nil), c.Scopes...)
}

func (c Config) discoveryEndpoint() string {
	if strings.TrimSpace(c.DiscoveryURL) != "" {
		return strings.TrimSpace(c.DiscoveryURL)
	}
	return strings.TrimRight(c.Issuer, "/") + "/.well-known/openid-configuration"
}

// String formats the config for logs with ClientSecret masked.
func (c Config) String() string {
	secret := ""
	if c.ClientSecret != "" {
		secret = "***"
	}
	return fmt.Sprintf("oidc.Config{ClientID:%q ClientSecret:%q Issuer:%q RedirectURI:%q Scopes:%v TenantID:%q}",
		c.ClientID, secret, c.Issuer, c.RedirectURI, c.Scopes, c.TenantID)
}

// GoString keeps %#v from leaking the secret.
func (c Config) GoString() string { return c.String() }
