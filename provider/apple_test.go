package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	oidc "github.com/andywang2011/go-oidc"
)

type fakeAppleVerifier struct {
	wantToken string
	claims    *oidc.Claims
}

func (f *fakeAppleVerifier) VerifyIDToken(_ context.Context, raw, _ string) (*oidc.Claims, error) {
	if raw != f.wantToken {
		return nil, errors.New("aud mismatch")
	}
	return f.claims, nil
}

func fakeAppleSecret(_ context.Context, clientID string) (string, error) {
	return "secret-of-" + clientID, nil
}

// newAppleTestProvider builds an appleProvider backed by fake verifiers and a
// fake Apple token/revoke endpoint.
func newAppleTestProvider(t *testing.T, verifiers []appleIDVerifier) (*appleProvider, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "auth-code" {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "native-idt", "refresh_token": "apple-rt"})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	audiences := make([]appleAudience, 0, len(verifiers))
	for i, v := range verifiers {
		audiences = append(audiences, appleAudience{clientID: []string{"svc-id", "bundle-a", "bundle-b"}[i], verifier: v})
	}
	p := &appleProvider{
		audiences:      audiences,
		secret:         fakeAppleSecret,
		doer:           srv.Client(),
		clientID:       "svc-id",
		redirectURI:    "https://app/cb",
		tokenEndpoint:  srv.URL + "/token",
		revokeEndpoint: srv.URL + "/revoke",
	}
	return p, srv
}

func TestNewAppleDisabled(t *testing.T) {
	if p := NewApple(AppleConfig{Enabled: false}); p != nil {
		t.Fatal("expected nil for disabled apple")
	}
	if p := NewApple(AppleConfig{Enabled: true, ClientID: "id"}); p != nil {
		t.Fatal("expected nil for incomplete apple config")
	}
}

func TestNewAppleEnabled(t *testing.T) {
	p := NewApple(AppleConfig{
		Enabled:    true,
		ClientID:   "com.example.app",
		TeamID:     "TEAM123",
		KeyID:      "KEY123",
		PrivateKey: "-----BEGIN PRIVATE KEY-----\ndummy\n-----END PRIVATE KEY-----",
		Callback:   "https://app/callback",
	})
	if p == nil {
		t.Fatal("expected non-nil apple provider")
	}
	if p.Name() != NameApple {
		t.Fatalf("name: %s", p.Name())
	}
}

func TestAppleVerifyNativeIDToken(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "idt", claims: &oidc.Claims{Sub: "apple-sub", Email: "a@b.com", EmailVerified: true}},
	})
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "idt"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "apple-sub" || prof.ProviderFamily != NameApple {
		t.Fatalf("profile: %+v", prof)
	}
}

func TestAppleMultiAudience(t *testing.T) {
	// First (Services ID) verifier rejects; second (bundle id) accepts.
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "other", claims: nil},
		&fakeAppleVerifier{wantToken: "bundle-idt", claims: &oidc.Claims{Sub: "sub-2"}},
	})
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "bundle-idt"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "sub-2" {
		t.Fatalf("subject: %s", prof.Subject)
	}
}

func TestApplePrivateRelayEmailUnverified(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "idt", claims: &oidc.Claims{
			Sub: "s", Email: "abc123@privaterelay.appleid.com", EmailVerified: true,
		}},
	})
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "idt"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.EmailVerified {
		t.Fatal("private relay email must be treated as unverified")
	}
}

func TestAppleUserJSONName(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "idt", claims: &oidc.Claims{Sub: "s"}},
	})
	userJSON := `{"name":{"firstName":"Jane","lastName":"Appleseed"},"email":"jane@icloud.com"}`
	prof, err := p.VerifyNative(context.Background(), NativeInput{IDToken: "idt", UserJSON: userJSON})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Nickname != "Jane Appleseed" || prof.Email != "jane@icloud.com" {
		t.Fatalf("profile: %+v", prof)
	}
}

func TestAppleNativeCodeCapturesRefreshToken(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{
		&fakeAppleVerifier{wantToken: "native-idt", claims: &oidc.Claims{Sub: "s"}},
	})
	prof, err := p.VerifyNative(context.Background(), NativeInput{Code: "auth-code"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Credentials == nil || prof.Credentials.RefreshToken != "apple-rt" {
		t.Fatalf("refresh token: %+v", prof.Credentials)
	}
	if _, ok := prof.Raw["apple_refresh_token"]; ok {
		t.Fatalf("apple_refresh_token leaked into Profile.Raw: %+v", prof.Raw)
	}
}

func TestAppleRevoke(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{&fakeAppleVerifier{}})
	if err := p.Revoke(context.Background(), "apple-rt"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := p.Revoke(context.Background(), ""); err != nil {
		t.Fatalf("empty revoke should no-op: %v", err)
	}
}

func TestAppleVerifyNativeNoCredential(t *testing.T) {
	p, _ := newAppleTestProvider(t, nil)
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}
