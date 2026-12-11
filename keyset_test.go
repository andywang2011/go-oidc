package oidc

import (
	"context"
	"crypto/rsa"
	"io"
	"net/http"
	"strings"
	"testing"
)

// S-114: a resource server can resolve JWKS keys by kid.
func TestS114_KeySetResolvesByKid(t *testing.T) {
	body := `{"keys":[{"kty":"RSA","kid":"k1","use":"sig","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri","e":"AQAB"}]}`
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
