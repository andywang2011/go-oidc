package provider

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	oidc "github.com/andywang2011/go-oidc"
)

// NameApple is the registry key for the Apple provider.
const NameApple = "apple"

const (
	// appleTokenEndpoint exchanges an authorization_code for tokens.
	appleTokenEndpoint = "https://appleid.apple.com/auth/token" //nolint:gosec // G101: a public endpoint URL, not a credential
	// appleRevokeEndpoint revokes a refresh token (account deletion / consent revoke).
	appleRevokeEndpoint = "https://appleid.apple.com/auth/revoke"
	// applePrivateRelayDomain is the suffix of Apple "Hide My Email" relay addresses.
	applePrivateRelayDomain = "@privaterelay.appleid.com"
)

// AppleRevoker revokes a stored Apple refresh token. The appleProvider satisfies
// it so the service layer can revoke tokens on account deletion or unbind.
type AppleRevoker interface {
	// Revoke invalidates the given Apple refresh token.
	Revoke(ctx context.Context, refreshToken string) error
}

// appleIDVerifier validates an Apple id_token for a single audience (client id).
type appleIDVerifier interface {
	VerifyIDToken(ctx context.Context, raw, nonce string) (*oidc.Claims, error)
}

// appleWebClient builds the web authorization URL and redeems the web code.
type appleWebClient interface {
	AuthURL(ctx context.Context, state, nonce, codeChallenge string) (string, error)
	Exchange(ctx context.Context, code, codeVerifier string) (idToken, accessToken string, err error)
}

// appleSecretProvider supplies the ES256 client_secret JWT for token/revoke calls.
type appleSecretProvider interface {
	ClientSecret(ctx context.Context) (string, error)
}

// appleProvider implements Sign in with Apple with native parity:
//   - multi-audience id_token validation (Services ID + native bundle ids);
//   - first-login name recovery from the form_post "user" JSON payload;
//   - private-relay email detection (EmailVerified=false to force explicit merge);
//   - native authorization_code exchange that captures the Apple refresh_token;
//   - refresh-token revocation via the AppleRevoker interface.
type appleProvider struct {
	web            appleWebClient
	verifiers      []appleIDVerifier
	secret         appleSecretProvider
	doer           Doer
	clientID       string
	redirectURI    string
	tokenEndpoint  string
	revokeEndpoint string
}

// NewApple builds a Sign in with Apple provider, or nil when the config is
// disabled or missing credentials so the registry skips it.
//
// Apple returns the user profile in a form_post callback; the service layer reads
// those POST form fields and drives Exchange / VerifyNative the same as any OIDC
// provider. The ES256 client_secret is generated on demand by the go-oidc
// AppleClientSecretGenerator from the configured private key.
func NewApple(cfg AppleConfig) Provider {
	if !cfg.Valid() {
		return nil
	}
	gen := oidc.NewAppleClientSecretGenerator(oidc.AppleClientSecretParams{
		TeamID:        cfg.TeamID,
		ClientID:      cfg.ClientID,
		KeyID:         cfg.KeyID,
		PrivateKeyPEM: []byte(cfg.PrivateKey),
	})
	web, err := oidc.NewApple(oidc.Config{
		ClientID:             cfg.ClientID,
		RedirectURI:          cfg.Callback,
		ClientSecretProvider: gen,
	})
	if err != nil {
		return nil
	}
	verifiers := make([]appleIDVerifier, 0, len(cfg.AudienceIDs()))
	for _, aud := range cfg.AudienceIDs() {
		c, err := oidc.NewApple(oidc.Config{
			ClientID:             aud,
			RedirectURI:          cfg.Callback,
			ClientSecretProvider: gen,
		})
		if err != nil {
			return nil
		}
		verifiers = append(verifiers, c)
	}
	return &appleProvider{
		web:            web,
		verifiers:      verifiers,
		secret:         gen,
		clientID:       cfg.ClientID,
		redirectURI:    cfg.Callback,
		tokenEndpoint:  appleTokenEndpoint,
		revokeEndpoint: appleRevokeEndpoint,
	}
}

// Name returns the provider key.
func (p *appleProvider) Name() string { return NameApple }

// AuthURL builds the Apple authorization URL (PKCE S256 + nonce).
func (p *appleProvider) AuthURL(ctx context.Context, ap AuthParams) (string, error) {
	return p.web.AuthURL(ctx, ap.State, ap.Nonce, ap.CodeChallenge)
}

// Exchange redeems the web code, verifies the id_token, and builds a profile.
func (p *appleProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	idToken, _, err := p.web.Exchange(ctx, code, ep.CodeVerifier)
	if err != nil {
		return nil, err
	}
	claims, err := p.verifyAny(ctx, idToken, ep.Nonce)
	if err != nil {
		return nil, err
	}
	return p.profile(claims, "", ""), nil
}

// VerifyNative handles native sign-in. When an authorization_code is present it
// is exchanged at the token endpoint to capture the refresh_token; otherwise the
// supplied id_token is verified directly. The first-login UserJSON (Apple form
// "user" field) supplies the display name on the initial authorization only.
func (p *appleProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	idToken := in.IDToken
	refreshToken := ""
	if in.Code != "" {
		tok, err := p.exchangeCode(ctx, in.Code)
		if err != nil {
			return nil, err
		}
		if tok.IDToken != "" {
			idToken = tok.IDToken
		}
		refreshToken = tok.RefreshToken
	}
	if idToken == "" {
		return nil, ErrNotImplemented
	}
	claims, err := p.verifyAny(ctx, idToken, in.Nonce)
	if err != nil {
		return nil, err
	}
	return p.profile(claims, in.UserJSON, refreshToken), nil
}

// verifyAny accepts the id_token if any configured audience validates it.
func (p *appleProvider) verifyAny(ctx context.Context, idToken, nonce string) (*oidc.Claims, error) {
	var lastErr error
	for _, v := range p.verifiers {
		claims, err := v.VerifyIDToken(ctx, idToken, nonce)
		if err == nil {
			return claims, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrNotImplemented
	}
	return nil, lastErr
}

// appleTokens is the subset of the token-endpoint response we consume.
type appleTokens struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

// exchangeCode trades a native authorization_code for id_token + refresh_token.
func (p *appleProvider) exchangeCode(ctx context.Context, code string) (*appleTokens, error) {
	secret, err := p.secret.ClientSecret(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {p.clientID},
		"client_secret": {secret},
		"redirect_uri":  {p.redirectURI},
	}
	var out appleTokens
	if _, err := postFormJSON(ctx, p.doer, p.tokenEndpoint, form, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Revoke invalidates an Apple refresh token at the revoke endpoint.
func (p *appleProvider) Revoke(ctx context.Context, refreshToken string) error {
	if strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	secret, err := p.secret.ClientSecret(ctx)
	if err != nil {
		return err
	}
	form := url.Values{
		"client_id":       {p.clientID},
		"client_secret":   {secret},
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	}
	_, err = postFormJSON(ctx, p.doer, p.revokeEndpoint, form, nil, nil)
	return err
}

// appleUserPayload is the first-login "user" form field (name + email).
type appleUserPayload struct {
	Name struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	} `json:"name"`
	Email string `json:"email"`
}

// profile maps verified claims (plus optional first-login user JSON and a native
// refresh token) to the normalized Profile.
func (p *appleProvider) profile(claims *oidc.Claims, userJSON, refreshToken string) *Profile {
	email := claims.Email
	verified := claims.EmailVerified
	name := claims.Name

	if userJSON != "" {
		var u appleUserPayload
		if err := json.Unmarshal([]byte(userJSON), &u); err == nil {
			if name == "" {
				name = strings.TrimSpace(u.Name.FirstName + " " + u.Name.LastName)
			}
			if email == "" {
				email = u.Email
			}
		}
	}

	// Apple "Hide My Email" relay addresses are not owner-verified mailboxes, so
	// never auto-merge on them: force EmailVerified=false to require explicit bind.
	if isApplePrivateRelay(email) {
		verified = false
	}

	raw := map[string]any{
		"sub":            claims.Sub,
		"email":          email,
		"email_verified": verified,
		"name":           name,
	}
	var creds *ProfileCredentials
	if refreshToken != "" {
		creds = &ProfileCredentials{RefreshToken: refreshToken}
	}
	return &Profile{
		Provider:       NameApple,
		ProviderFamily: NameApple,
		Subject:        claims.Sub,
		Email:          email,
		EmailVerified:  verified,
		Nickname:       name,
		Raw:            raw,
		Credentials:    creds,
	}
}

// isApplePrivateRelay reports whether email is an Apple "Hide My Email" address.
func isApplePrivateRelay(email string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(email)), applePrivateRelayDomain)
}

// AppleConfig configures Sign in with Apple.
type AppleConfig struct {
	Enabled    bool
	ClientID   string
	BundleIDs  []string
	TeamID     string
	KeyID      string
	PrivateKey string
	Callback   string
}

// AudienceIDs returns unique client ids accepted for id_token aud validation.
func (c AppleConfig) AudienceIDs() []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, 1+len(c.BundleIDs))
	for _, id := range append([]string{c.ClientID}, c.BundleIDs...) {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// Valid reports whether Apple is enabled with minimum credentials.
func (c AppleConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.TeamID != "" && c.KeyID != "" && c.PrivateKey != "" && c.Callback != ""
}
