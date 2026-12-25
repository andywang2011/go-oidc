package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	// Revoke invalidates the given Apple refresh token, whether it was issued to
	// the web Services ID or to one of the native bundle ids.
	Revoke(ctx context.Context, refreshToken string) error
}

// appleIDVerifier validates an Apple id_token for a single audience (client id).
type appleIDVerifier interface {
	VerifyIDToken(ctx context.Context, raw, nonce string) (*oidc.Claims, error)
}

// appleAudience is one client id of ours with the verifier for its id_tokens.
type appleAudience struct {
	clientID string
	verifier appleIDVerifier
}

// appleWebClient builds the web authorization URL.
type appleWebClient interface {
	AuthURL(ctx context.Context, state, nonce, codeChallenge string) (string, error)
}

// appleSecretFunc signs the ES256 client_secret JWT for token/revoke calls. Its
// subject must be the client id that the same request sends.
type appleSecretFunc func(ctx context.Context, clientID string) (string, error)

// appleProvider implements Sign in with Apple with native parity:
//   - multi-audience id_token validation (Services ID + native bundle ids);
//   - first-login name recovery from the form_post "user" JSON payload;
//   - private-relay email detection (EmailVerified=false to force explicit merge);
//   - web and native code exchange that captures the Apple refresh_token;
//   - refresh-token revocation via the AppleRevoker interface.
//
// Apple binds codes and refresh tokens to the client they were issued to: the
// bundle id for a native app, the Services ID for the web.
type appleProvider struct {
	web            appleWebClient
	audiences      []appleAudience // the Services ID first, then the bundle ids
	secret         appleSecretFunc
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
	generator := func(clientID string) *oidc.AppleClientSecretGenerator {
		return oidc.NewAppleClientSecretGenerator(oidc.AppleClientSecretParams{
			TeamID:        cfg.TeamID,
			ClientID:      clientID,
			KeyID:         cfg.KeyID,
			PrivateKeyPEM: []byte(cfg.PrivateKey),
		})
	}
	web, err := oidc.NewApple(oidc.Config{
		ClientID:             cfg.ClientID,
		RedirectURI:          cfg.Callback,
		ClientSecretProvider: generator(cfg.ClientID),
	})
	if err != nil {
		return nil
	}
	audiences := make([]appleAudience, 0, len(cfg.AudienceIDs()))
	for _, aud := range cfg.AudienceIDs() {
		c, err := oidc.NewApple(oidc.Config{
			ClientID:             aud,
			RedirectURI:          cfg.Callback,
			ClientSecretProvider: generator(aud),
		})
		if err != nil {
			return nil
		}
		audiences = append(audiences, appleAudience{clientID: aud, verifier: c})
	}
	return &appleProvider{
		web:       web,
		audiences: audiences,
		secret: func(ctx context.Context, clientID string) (string, error) {
			return generator(clientID).ClientSecret(ctx)
		},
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

// Exchange redeems the web code, verifies the id_token, and builds a profile
// whose Credentials carry the refresh token.
func (p *appleProvider) Exchange(ctx context.Context, code string, ep ExchangeParams) (*Profile, error) {
	tok, err := p.exchangeCode(ctx, p.clientID, code, ep.CodeVerifier)
	if err != nil {
		return nil, err
	}
	claims, _, err := p.verifyAny(ctx, tok.IDToken, ep.Nonce)
	if err != nil {
		return nil, err
	}
	return p.profile(claims, "", tok.RefreshToken), nil
}

// VerifyNative handles native sign-in. With an authorization_code it also
// captures the refresh_token, which Revoke needs when the account is deleted.
// Send the id_token along with the code: its audience says which app the code
// belongs to, which is required when several bundle ids are configured. The
// first-login UserJSON (Apple form "user" field) supplies the display name on
// the initial authorization only.
func (p *appleProvider) VerifyNative(ctx context.Context, in NativeInput) (*Profile, error) {
	if in.IDToken == "" && in.Code == "" {
		return nil, ErrNotImplemented
	}
	var claims *oidc.Claims
	var clientID string
	var err error
	if in.IDToken != "" {
		// Verified before the exchange, so a forged token never costs a call to Apple.
		claims, clientID, err = p.verifyAny(ctx, in.IDToken, in.Nonce)
	} else {
		clientID, err = p.nativeClientID()
	}
	if err != nil {
		return nil, err
	}
	if in.Code == "" {
		return p.profile(claims, in.UserJSON, ""), nil
	}

	tok, err := p.exchangeCode(ctx, clientID, in.Code, "")
	if err != nil {
		return nil, err
	}
	exchanged, _, err := p.verifyAny(ctx, tok.IDToken, in.Nonce)
	if err != nil {
		return nil, err
	}
	if claims != nil && claims.Sub != exchanged.Sub {
		return nil, fmt.Errorf("%w: apple code and id_token belong to different users", ErrTokenExchange)
	}
	return p.profile(exchanged, in.UserJSON, tok.RefreshToken), nil
}

// nativeClientID picks the client of a native code that came without id_token.
func (p *appleProvider) nativeClientID() (string, error) {
	var bundles []string
	for _, a := range p.audiences {
		if a.clientID != p.clientID {
			bundles = append(bundles, a.clientID)
		}
	}
	switch len(bundles) {
	case 0:
		return p.clientID, nil
	case 1:
		return bundles[0], nil
	default:
		return "", errors.New("provider: apple native code needs its id_token when several bundle ids are configured")
	}
}

// verifyAny accepts the id_token if any configured audience validates it, and
// returns the client id of that audience.
func (p *appleProvider) verifyAny(ctx context.Context, idToken, nonce string) (*oidc.Claims, string, error) {
	var lastErr error
	for _, a := range p.audiences {
		claims, err := a.verifier.VerifyIDToken(ctx, idToken, nonce)
		if err == nil {
			return claims, a.clientID, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrNotImplemented
	}
	return nil, "", lastErr
}

// appleTokens is the subset of the token-endpoint response we consume.
type appleTokens struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

// exchangeCode trades an authorization_code for id_token + refresh_token as the
// client it was issued to. Apple wants redirect_uri only when the authorization
// request had one: always on the web, never in a native app.
func (p *appleProvider) exchangeCode(ctx context.Context, clientID, code, codeVerifier string) (*appleTokens, error) {
	secret, err := p.secret(ctx, clientID)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"client_secret": {secret},
	}
	if clientID == p.clientID {
		form.Set("redirect_uri", p.redirectURI)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	var out appleTokens
	if _, err := postFormJSON(ctx, p.doer, p.tokenEndpoint, form, nil, &out); err != nil {
		return nil, err
	}
	if out.IDToken == "" {
		return nil, fmt.Errorf("%w: apple returned no id_token", ErrTokenExchange)
	}
	return &out, nil
}

// Revoke invalidates an Apple refresh token at the revoke endpoint.
//
// Only the client that got the token can revoke it, and the token does not say
// which one that was, so every configured client is asked. It succeeds when one
// of them is accepted and Apple answered all the others. An outage is an error
// even then, because the client that failed may be the right one. Repeating the
// call is safe: Apple also accepts a token that is already revoked.
func (p *appleProvider) Revoke(ctx context.Context, refreshToken string) error {
	if strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	var refused, failed []error
	for _, a := range p.audiences {
		err := p.revokeAs(ctx, a.clientID, refreshToken)
		var status *httpStatusError
		switch {
		case err == nil:
		case errors.As(err, &status) && (status.status == http.StatusBadRequest || status.status == http.StatusUnauthorized):
			refused = append(refused, fmt.Errorf("client %s: %w", a.clientID, err))
		default:
			failed = append(failed, fmt.Errorf("client %s: %w", a.clientID, err))
		}
	}
	if len(failed) == 0 && len(refused) < len(p.audiences) {
		return nil
	}
	return fmt.Errorf("provider: apple revoke: %w", errors.Join(append(failed, refused...)...))
}

func (p *appleProvider) revokeAs(ctx context.Context, clientID, refreshToken string) error {
	secret, err := p.secret(ctx, clientID)
	if err != nil {
		return err
	}
	form := url.Values{
		"client_id":       {clientID},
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
	Enabled bool
	// ClientID is the Services ID of the web flow.
	ClientID string
	// BundleIDs are the native apps. They must be allowed to use the key KeyID.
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
