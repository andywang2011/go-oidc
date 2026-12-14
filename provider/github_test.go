package provider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newGitHubTestProvider(t *testing.T) (*githubProvider, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "code-1" {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-at"})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 42, "login": "octocat", "name": "The Octocat", "avatar_url": "https://gh/a.png",
		})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "secondary@x.com", "primary": false, "verified": true},
			{"email": "octo@github.com", "primary": true, "verified": true},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p := &githubProvider{
		cfg:           GitHubConfig{Enabled: true, ClientID: "id", ClientSecret: "secret", Callback: "https://app/cb"},
		doer:          srv.Client(),
		authEndpoint:  srv.URL + "/authorize",
		tokenEndpoint: srv.URL + "/token",
		apiBase:       srv.URL,
	}
	return p, srv
}

func TestGitHubAuthURL(t *testing.T) {
	p, _ := newGitHubTestProvider(t)
	raw, err := p.AuthURL(context.Background(), AuthParams{State: "st"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if u.Query().Get("client_id") != "id" || u.Query().Get("state") != "st" {
		t.Fatalf("query: %v", u.Query())
	}
}

func TestGitHubExchange(t *testing.T) {
	p, _ := newGitHubTestProvider(t)
	prof, err := p.Exchange(context.Background(), "code-1", ExchangeParams{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Subject != "42" || prof.Email != "octo@github.com" || !prof.EmailVerified {
		t.Fatalf("profile: %+v", prof)
	}
	if prof.Nickname != "The Octocat" || prof.Provider != NameGitHub {
		t.Fatalf("profile meta: %+v", prof)
	}
}

func TestGitHubVerifyNativeUnsupported(t *testing.T) {
	p, _ := newGitHubTestProvider(t)
	if _, err := p.VerifyNative(context.Background(), NativeInput{}); err != ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}

func TestNewGitHubDisabled(t *testing.T) {
	if NewGitHub(GitHubConfig{Enabled: false}) != nil {
		t.Fatal("expected nil")
	}
}

type fnDoer func(*http.Request) (*http.Response, error)

func (f fnDoer) Do(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

// A rejected code is a failed login, not an unsupported flow.
func TestGitHubRejectedCodeIsTokenExchangeError(t *testing.T) {
	p := &githubProvider{
		cfg:           GitHubConfig{Enabled: true, ClientID: "id", ClientSecret: "s", Callback: "https://app/cb"},
		doer:          fnDoer(func(*http.Request) (*http.Response, error) { return jsonResp(`{"error":"bad_verification_code"}`), nil }),
		tokenEndpoint: "https://gh/token",
	}
	_, err := p.Exchange(context.Background(), "c", ExchangeParams{})
	if !errors.Is(err, ErrTokenExchange) || errors.Is(err, ErrNotImplemented) {
		t.Fatalf("err = %v", err)
	}
}

func TestGitHubUserWithoutIDIsRejected(t *testing.T) {
	p := &githubProvider{
		doer:    fnDoer(func(*http.Request) (*http.Response, error) { return jsonResp(`{"message":"Bad credentials"}`), nil }),
		apiBase: "https://api.gh",
	}
	if _, err := p.profile(context.Background(), "tok"); !errors.Is(err, ErrTokenExchange) {
		t.Fatalf("a user with id 0 must not become subject \"0\": %v", err)
	}
}
