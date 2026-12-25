package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	oidc "github.com/andywang2011/go-oidc"
	"github.com/golang-jwt/jwt/v5"
)

// appleServer behaves like Apple: a code or token works only for its own client,
// and the client secret must be signed for that client.
type appleServer struct {
	owner  string // client the code and the refresh token were issued to
	idt    string // id_token returned by the exchange
	status map[string]int
	forms  []url.Values
}

func (s *appleServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.forms = append(s.forms, r.Form)
	client := r.Form.Get("client_id")
	if code := s.status[client]; code != 0 {
		w.WriteHeader(code)
		return
	}
	if client != s.owner || r.Form.Get("client_secret") != "secret-of-"+client {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/token" {
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": s.idt, "refresh_token": "rt-" + client})
	}
}

func newAppleClientProvider(t *testing.T, s *appleServer, clients ...string) *appleProvider {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	p := &appleProvider{
		secret:         fakeAppleSecret,
		doer:           srv.Client(),
		clientID:       "svc-id",
		redirectURI:    "https://app/cb",
		tokenEndpoint:  srv.URL + "/token",
		revokeEndpoint: srv.URL + "/revoke",
	}
	for _, c := range clients {
		p.audiences = append(p.audiences, appleAudience{
			clientID: c,
			verifier: &fakeAppleVerifier{wantToken: "idt-" + c, claims: &oidc.Claims{Sub: "user"}},
		})
	}
	return p
}

func TestAppleNativeCodeUsesTheAudienceOfTheIDToken(t *testing.T) {
	s := &appleServer{owner: "bundle-b", idt: "idt-bundle-b"}
	p := newAppleClientProvider(t, s, "svc-id", "bundle-a", "bundle-b")
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "idt-bundle-b", Code: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Credentials == nil || prof.Credentials.RefreshToken != "rt-bundle-b" {
		t.Fatal("refresh token of the bundle id is missing")
	}
	if _, ok := s.forms[0]["redirect_uri"]; ok {
		t.Fatal("a native code must be redeemed without redirect_uri")
	}
}

func TestAppleNativeCodeWithoutIDToken(t *testing.T) {
	s := &appleServer{owner: "bundle-a", idt: "idt-bundle-a"}
	if _, err := newAppleClientProvider(t, s, "svc-id", "bundle-a").
		VerifyNative(context.Background(), NativeInput{Code: "c"}); err != nil {
		t.Fatalf("the only bundle id should be used: %v", err)
	}
	s.forms = nil
	if _, err := newAppleClientProvider(t, s, "svc-id", "bundle-a", "bundle-b").
		VerifyNative(context.Background(), NativeInput{Code: "c"}); err == nil {
		t.Fatal("several bundle ids: want an error instead of a guess")
	}
	if len(s.forms) != 0 {
		t.Fatal("the code must not be spent on a guess")
	}
}

func TestAppleNativeForgedIDTokenIsNotExchanged(t *testing.T) {
	s := &appleServer{owner: "bundle-a", idt: "idt-bundle-a"}
	p := newAppleClientProvider(t, s, "svc-id", "bundle-a")
	if _, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "forged", Code: "c"}); err == nil {
		t.Fatal("want an error")
	}
	if len(s.forms) != 0 {
		t.Fatal("Apple was called for a forged id_token")
	}
}

func TestAppleNativeCodeOfAnotherUser(t *testing.T) {
	s := &appleServer{owner: "bundle-a", idt: "other"}
	p := newAppleClientProvider(t, s, "svc-id", "bundle-a")
	p.audiences = append(p.audiences, appleAudience{
		clientID: "bundle-b",
		verifier: &fakeAppleVerifier{wantToken: "other", claims: &oidc.Claims{Sub: "someone-else"}},
	})
	_, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "idt-bundle-a", Code: "c"})
	if !errors.Is(err, ErrTokenExchange) {
		t.Fatalf("want ErrTokenExchange, got %v", err)
	}
}

func TestAppleWebExchangeKeepsRefreshToken(t *testing.T) {
	s := &appleServer{owner: "svc-id", idt: "idt-svc-id"}
	p := newAppleClientProvider(t, s, "svc-id", "bundle-a")
	prof, err := p.Exchange(context.Background(), "c", ExchangeParams{CodeVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Credentials == nil || prof.Credentials.RefreshToken != "rt-svc-id" {
		t.Fatal("refresh token is missing")
	}
	if f := s.forms[0]; f.Get("redirect_uri") != "https://app/cb" || f.Get("code_verifier") != "v" {
		t.Fatalf("web exchange needs redirect_uri and code_verifier, got %q and %q", f.Get("redirect_uri"), f.Get("code_verifier"))
	}
}

func TestAppleExchangeWithoutIDToken(t *testing.T) {
	p := newAppleClientProvider(t, &appleServer{owner: "svc-id"}, "svc-id")
	if _, err := p.Exchange(context.Background(), "c", ExchangeParams{}); !errors.Is(err, ErrTokenExchange) {
		t.Fatalf("want ErrTokenExchange, got %v", err)
	}
}

func TestAppleRevokeFindsTheClient(t *testing.T) {
	for _, tc := range []struct {
		name, owner string
		status      map[string]int
		wantErr     bool
	}{
		{name: "web token", owner: "svc-id"},
		{name: "native token", owner: "bundle-b"},
		{name: "unknown client", owner: "removed-app", wantErr: true},
		{name: "outage of the right client", owner: "bundle-b", status: map[string]int{"bundle-b": 503}, wantErr: true},
		{name: "outage of another client", owner: "svc-id", status: map[string]int{"bundle-a": 429}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &appleServer{owner: tc.owner, status: tc.status}
			err := newAppleClientProvider(t, s, "svc-id", "bundle-a", "bundle-b").Revoke(context.Background(), "secret-rt")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if len(s.forms) != 3 {
				t.Fatalf("asked %d clients, want 3", len(s.forms))
			}
			if err != nil && strings.Contains(err.Error(), "secret-rt") {
				t.Fatal("the error contains the token")
			}
		})
	}
}

func TestNewAppleSignsTheSecretForEachClient(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := NewApple(AppleConfig{
		Enabled: true, ClientID: "svc-id", BundleIDs: []string{"bundle-a"}, TeamID: "T", KeyID: "K", Callback: "https://app/cb",
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}).(*appleProvider)
	if !ok || len(p.audiences) != 2 {
		t.Fatalf("unexpected provider %+v", p)
	}
	for _, a := range p.audiences {
		secret, err := p.secret(context.Background(), a.clientID)
		if err != nil {
			t.Fatal(err)
		}
		var claims jwt.RegisteredClaims
		if _, err := jwt.ParseWithClaims(secret, &claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }); err != nil {
			t.Fatal(err)
		}
		if claims.Subject != a.clientID {
			t.Fatalf("secret for %s has subject %s", a.clientID, claims.Subject)
		}
	}
}
