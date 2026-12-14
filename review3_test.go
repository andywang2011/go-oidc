package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func (e *testOIDCEnv) signClaims(t *testing.T, c idTokenClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = e.kid
	s, err := tok.SignedString(e.rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *testOIDCEnv) claims(aud []string, azp, sub string) idTokenClaims {
	return idTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: e.issuer, Subject: sub, Audience: aud,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Nonce: "n1", Azp: azp,
	}
}

func TestVerifyIDToken_AuthorizedPartyAndSubject(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	c := env.newClient(t, nil)
	ctx := context.Background()
	cases := []struct {
		name string
		c    idTokenClaims
		ok   bool
	}{
		{"single aud, no azp", env.claims([]string{env.clientID}, "", "u1"), true},
		{"single aud, azp is us", env.claims([]string{env.clientID}, env.clientID, "u1"), true},
		{"two aud, azp is us", env.claims([]string{env.clientID, "other"}, env.clientID, "u1"), true},
		{"two aud, no azp", env.claims([]string{env.clientID, "other"}, "", "u1"), false},
		{"two aud, azp is other", env.claims([]string{env.clientID, "other"}, "other", "u1"), false},
		{"single aud, azp is other", env.claims([]string{env.clientID}, "other", "u1"), false},
		{"empty subject", env.claims([]string{env.clientID}, "", ""), false},
	}
	for _, tc := range cases {
		_, err := c.VerifyIDToken(ctx, env.signClaims(t, tc.c), "n1")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestDiscoveryWithoutIssuerIsRejectedWhenNoneConfigured(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	env.issuer = "" // the document now advertises no issuer
	c, err := NewClient(Config{
		ClientID: env.clientID, RedirectURI: "https://app/cb", HTTPClient: env.server.Client(),
		DiscoveryURL: env.server.URL + "/.well-known/openid-configuration",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuthURL(context.Background(), "s", "n", "c"); err == nil || !strings.Contains(err.Error(), "no issuer") {
		t.Fatalf("err = %v", err)
	}
}

func idpDoer(body string, status int) HTTPDoer {
	return doerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}

func TestDiscoveryEndpointsMustBeHTTPS(t *testing.T) {
	doc := `{"issuer":"https://idp.example","authorization_endpoint":"https://idp.example/a","token_endpoint":"http://idp.example/token","jwks_uri":"https://idp.example/jwks"}`
	if _, err := fetchDiscovery(context.Background(), idpDoer(doc, 200), "https://idp.example/.well-known/openid-configuration"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("cleartext token endpoint accepted: %v", err)
	}
	doc = strings.Replace(doc, "http://idp.example/token", "https://idp.example/token", 1)
	if _, err := fetchDiscovery(context.Background(), idpDoer(doc, 200), "https://idp.example/x"); err != nil {
		t.Fatal(err)
	}
}

func TestAuthURLKeepsProviderQuery(t *testing.T) {
	doc := `{"issuer":"https://idp.example","authorization_endpoint":"https://idp.example/a?tenant=t1","token_endpoint":"https://idp.example/t","jwks_uri":"https://idp.example/j"}`
	c, err := NewClient(Config{ClientID: "c", Issuer: "https://idp.example", RedirectURI: "https://app/cb", HTTPClient: idpDoer(doc, 200)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.AuthURL(context.Background(), "s", "n", "ch")
	if err != nil || !strings.Contains(u, "tenant=t1") || !strings.Contains(u, "code_challenge=ch") {
		t.Fatalf("url=%s err=%v", u, err)
	}
}

func TestExchangeNonJSONErrorBodyReportsStatus(t *testing.T) {
	_, _, err := exchangeCode(context.Background(), idpDoer("<html>Bad Gateway</html>", 502), "https://idp.example/t",
		Config{ClientID: "c", RedirectURI: "https://app/cb"}, "code", "verifier")
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v", err)
	}
}

func rsaJWK(kid string, k *rsa.PrivateKey) map[string]string {
	return map[string]string{"kty": "RSA", "kid": kid, "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

func TestJWKS_UnusableKeysAreSkippedNotFatal(t *testing.T) {
	good, _ := rsa.GenerateKey(rand.Reader, 2048)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	body, _ := json.Marshal(map[string]any{"keys": []any{
		map[string]string{"kty": "OKP", "kid": "ed", "crv": "Ed25519", "x": "AAAA"},
		rsaJWK("weak", weak),
		rsaJWK("good", good),
	}})
	keys, err := fetchJWKS(context.Background(), idpDoer(string(body), 200), "https://idp.example/jwks")
	if err != nil || len(keys) != 1 || keys["good"] == nil {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	only, _ := json.Marshal(map[string]any{"keys": []any{rsaJWK("weak", weak)}})
	if _, err := fetchJWKS(context.Background(), idpDoer(string(only), 200), "https://idp.example/jwks"); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("a JWKS with only a weak key must fail with the reason: %v", err)
	}
}

func TestRSAExponentBounds(t *testing.T) {
	n := base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 2100).Bytes())
	for _, e := range []string{"", "AA", "AQ", "AAAAAAE", "_____w"} { // 0, 1, 1, too long, 0xFFFFFFFF (even? odd but huge)
		if _, err := rsaPublicKeyFromJWK(n, e); err == nil && e != "_____w" {
			t.Errorf("exponent %q accepted", e)
		}
	}
	if _, err := rsaPublicKeyFromJWK(n, "AQAB"); err != nil {
		t.Fatal(err)
	}
}

func TestMicrosoftTenantIsValidated(t *testing.T) {
	for _, bad := range []string{"x/../y", "a b", "evil.com/../../", "t?x=1", "a#b"} {
		if _, err := NewMicrosoft(Config{ClientID: "c", RedirectURI: "https://app/cb", TenantID: bad}); err == nil {
			t.Errorf("tenant %q accepted", bad)
		}
	}
	for _, good := range []string{"", "common", "organizations", "consumers", "contoso.onmicrosoft.com", "72f988bf-86f1-41af-91ab-2d7cd011db47"} {
		if _, err := NewMicrosoft(Config{ClientID: "c", RedirectURI: "https://app/cb", TenantID: good}); err != nil {
			t.Errorf("tenant %q rejected: %v", good, err)
		}
	}
}

func TestConfigValidate_IssuerSchemeAndOpenIDScope(t *testing.T) {
	base := Config{ClientID: "c", RedirectURI: "https://app/cb", Issuer: "https://idp.example"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	c := base
	c.Issuer = "http://idp.example"
	if c.Validate() == nil {
		t.Error("cleartext issuer accepted")
	}
	c = base
	c.Scopes = []string{"profile", "email"}
	if c.Validate() == nil {
		t.Error("scopes without openid accepted")
	}
}

func TestAppleClientSecretNeedsIdentifiers(t *testing.T) {
	if _, err := NewAppleClientSecretGenerator(AppleClientSecretParams{}).ClientSecret(context.Background()); err == nil {
		t.Fatal("empty params must fail")
	}
}
