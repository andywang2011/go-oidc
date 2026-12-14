package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
)

// S-114: a resource server can resolve JWKS keys by kid.
func TestKeySetResolvesByKid(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	body := `{"keys":[{"kty":"RSA","kid":"k1","use":"sig","n":"` + n + `","e":"AQAB"}]}`
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	set, err := NewKeySet(KeySetConfig{JWKSURI: "https://idp.example/jwks", HTTPClient: doer})
	if err != nil {
		t.Fatal(err)
	}
	key, err := set.Key(context.Background(), "k1")
	if _, ok := key.(*rsa.PublicKey); err != nil || !ok {
		t.Fatalf("key=%T err=%v", key, err)
	}
	if _, err := set.Key(context.Background(), "other"); err == nil {
		t.Fatal("unknown kid")
	}
	for _, uri := range []string{"", "http://idp.example/jwks", "relative"} {
		if _, err := NewKeySet(KeySetConfig{JWKSURI: uri}); err == nil {
			t.Fatalf("%q accepted", uri)
		}
	}
	if _, err := NewKeySet(KeySetConfig{JWKSURI: "http://127.0.0.1:9/jwks"}); err != nil {
		t.Fatalf("loopback http is for local development: %v", err)
	}
}
