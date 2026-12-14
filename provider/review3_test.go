package provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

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
