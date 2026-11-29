package provider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	oidc "github.com/andywang2011/go-oidc"
	"github.com/golang-jwt/jwt/v5"
)

// oidcTestEnv is a minimal OIDC IdP backed by httptest for provider tests.
type oidcTestEnv struct {
	server   *httptest.Server
	issuer   string
	clientID string
	key      *rsa.PrivateKey
	kid      string
}

func newOIDCTestEnv(t *testing.T) *oidcTestEnv {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env := &oidcTestEnv{clientID: "client-x", key: key, kid: "kid-1"}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 env.issuer,
			"authorization_endpoint": env.server.URL + "/authorize",
			"token_endpoint":         env.server.URL + "/token",
			"jwks_uri":               env.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{"kty": "RSA", "kid": env.kid, "use": "sig", "alg": "RS256", "n": n, "e": e},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idToken, err := env.signToken("sub-123", "nonce-1", time.Now().Add(time.Hour))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "at-1",
			"id_token":     idToken,
			"token_type":   "Bearer",
		})
	})
	env.server = httptest.NewServer(mux)
	env.issuer = env.server.URL
	t.Cleanup(env.server.Close)
	return env
}

func (e *oidcTestEnv) signToken(sub, nonce string, exp time.Time) (string, error) {
	type claims struct {
		jwt.RegisteredClaims
		Email         string `json:"email"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
		EmailVerified bool   `json:"email_verified"`
		Nonce         string `json:"nonce"`
	}
	c := claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    e.issuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{e.clientID},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		Email:         "u@example.com",
		Name:          "User",
		Picture:       "https://example.com/a.png",
		EmailVerified: true,
		Nonce:         nonce,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = e.kid
	return tok.SignedString(e.key)
}

func (e *oidcTestEnv) provider(t *testing.T) *oidcProvider {
	t.Helper()
	client, err := oidc.NewClient(oidc.Config{
		ClientID:     e.clientID,
		ClientSecret: "secret",
		Issuer:       e.issuer,
		RedirectURI:  "https://app/callback",
		HTTPClient:   e.server.Client(),
		DiscoveryURL: e.server.URL + "/.well-known/openid-configuration",
	})
	if err != nil {
		t.Fatalf("new oidc client: %v", err)
	}
	return &oidcProvider{name: NameGoogle, client: client}
}

func TestOIDCProviderAuthURL(t *testing.T) {
	p := newOIDCTestEnv(t).provider(t)
	raw, err := p.AuthURL(context.Background(), AuthParams{State: "st", Nonce: "nonce-1", CodeChallenge: "chal"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	if q.Get("state") != "st" || q.Get("nonce") != "nonce-1" {
		t.Fatalf("missing state/nonce: %v", q)
	}
	if q.Get("code_challenge") != "chal" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing pkce: %v", q)
	}
}

func TestOIDCProviderExchange(t *testing.T) {
	p := newOIDCTestEnv(t).provider(t)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{CodeVerifier: "verifier-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", Nonce: "nonce-1"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "sub-123" || prof.Email != "u@example.com" || !prof.EmailVerified {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.Provider != NameGoogle || prof.Nickname != "User" {
		t.Fatalf("profile meta: %+v", prof)
	}
}

func TestOIDCProviderVerifyNative(t *testing.T) {
	env := newOIDCTestEnv(t)
	p := env.provider(t)
	idToken, err := env.signToken("sub-123", "nonce-1", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: idToken, Nonce: "nonce-1"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "sub-123" {
		t.Fatalf("subject: %s", prof.Subject)
	}
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}
