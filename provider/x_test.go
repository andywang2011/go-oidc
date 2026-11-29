package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

)

func newXTestProvider(t *testing.T) *xProvider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/2/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code_verifier") == "" {
			http.Error(w, "missing verifier", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "x-at"})
	})
	mux.HandleFunc("/2/users/me", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"id": "99", "name": "X User", "username": "xuser", "profile_image_url": "https://x/a.png"},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &xProvider{
		cfg:           XConfig{Enabled: true, ClientID: "id", ClientSecret: "secret", Callback: "https://app/cb"},
		doer:          srv.Client(),
		authEndpoint:  srv.URL + "/authorize",
		tokenEndpoint: srv.URL + "/2/oauth2/token",
		apiBase:       srv.URL,
	}
}

func TestXAuthURLPKCE(t *testing.T) {
	p := newXTestProvider(t)
	raw, err := p.AuthURL(context.Background(), AuthParams{State: "st", CodeChallenge: "chal"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if u.Query().Get("code_challenge") != "chal" || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("pkce missing: %v", u.Query())
	}
}

func TestXExchange(t *testing.T) {
	p := newXTestProvider(t)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{CodeVerifier: "verifier"})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "99" || prof.Nickname != "X User" {
		t.Fatalf("profile: %+v", prof)
	}
}

func TestNewXDisabled(t *testing.T) {
	if NewX(XConfig{Enabled: false}) != nil {
		t.Fatal("expected nil")
	}
}
