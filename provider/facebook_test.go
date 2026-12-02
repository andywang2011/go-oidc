package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// newFacebookTestProvider spins up a fake Graph API. tokenValid toggles whether
// debug_token reports the token as valid and app-matched.
func newFacebookTestProvider(t *testing.T, tokenValid bool) *facebookProvider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v19.0/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != "code-1" {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "fb-at"})
	})
	mux.HandleFunc("/debug_token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"app_id": "fb-app", "is_valid": tokenValid, "user_id": "fb-uid"},
		})
	})
	mux.HandleFunc("/v19.0/me", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "fb-uid", "name": "Zuck", "email": "zuck@fb.com",
			"picture":            map[string]any{"data": map[string]any{"url": "https://fb/a.png"}},
			"token_for_business": "tfb-123",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &facebookProvider{
		cfg:        FacebookConfig{Enabled: true, AppID: "fb-app", AppSecret: "secret", Callback: "https://app/cb"},
		doer:       srv.Client(),
		graphVer:   "v19.0",
		dialogBase: srv.URL,
		graphBase:  srv.URL,
	}
}

func TestFacebookAuthURL(t *testing.T) {
	p := newFacebookTestProvider(t, true)
	raw, err := p.AuthURL(context.Background(), AuthParams{State: "st"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if u.Query().Get("client_id") != "fb-app" || u.Query().Get("state") != "st" {
		t.Fatalf("query: %v", u.Query())
	}
}

func TestFacebookExchange(t *testing.T) {
	p := newFacebookTestProvider(t, true)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "fb-uid" || prof.Email != "zuck@fb.com" {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.EmailVerified {
		t.Fatal("facebook email must be unverified")
	}
	if prof.ProviderFamily != FamilyFacebook || prof.LinkKey != "tfb-123" {
		t.Fatalf("family/linkkey: %+v", prof)
	}
}

func TestFacebookVerifyNative(t *testing.T) {
	p := newFacebookTestProvider(t, true)
	prof, err := p.VerifyNative(context.Background(), NativeInput{AccessToken: "fb-at"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "fb-uid" {
		t.Fatalf("subject: %s", prof.Subject)
	}
}

func TestFacebookDebugTokenInvalid(t *testing.T) {
	p := newFacebookTestProvider(t, false)
	if _, err := p.VerifyNative(context.Background(), NativeInput{AccessToken: "fb-at"}); err == nil {
		t.Fatal("expected debug_token validation failure")
	}
}

func TestFacebookDebugTokenAppMismatch(t *testing.T) {
	p := newFacebookTestProvider(t, true)
	p.cfg.AppID = "other-app"
	if _, err := p.VerifyNative(context.Background(), NativeInput{AccessToken: "fb-at"}); err == nil {
		t.Fatal("expected app_id mismatch failure")
	}
}

func TestNewFacebookDisabled(t *testing.T) {
	if NewFacebook(FacebookConfig{Enabled: false}) != nil {
		t.Fatal("expected nil")
	}
}
