package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

)

func newWeiboTestProvider(t *testing.T) *weiboProvider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "wb-at", "uid": "12345"})
	})
	mux.HandleFunc("/2/users/show.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 12345, "screen_name": "weibo-user", "avatar_large": "https://wb/a.png",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &weiboProvider{
		cfg:           WeiboConfig{Enabled: true, ClientID: "id", ClientSecret: "secret", Callback: "https://app/cb"},
		doer:          srv.Client(),
		authEndpoint:  srv.URL + "/oauth2/authorize",
		tokenEndpoint: srv.URL + "/oauth2/access_token",
		apiBase:       srv.URL,
	}
}

func TestWeiboExchange(t *testing.T) {
	p := newWeiboTestProvider(t)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "12345" || prof.Nickname != "weibo-user" {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.Email != "" {
		t.Fatalf("weibo should not return email, got %q", prof.Email)
	}
}

func TestWeiboVerifyNativeUnsupported(t *testing.T) {
	p := newWeiboTestProvider(t)
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}

func TestNewWeiboDisabled(t *testing.T) {
	if NewWeibo(WeiboConfig{Enabled: false}) != nil {
		t.Fatal("expected nil")
	}
}
