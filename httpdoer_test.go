package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// The default client must refuse loopback targets: a malicious issuer could
// otherwise point jwks_uri at an internal service.
func TestDefaultHTTPClient_RefusesLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := resolveHTTPClient(nil).Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("default client reached a loopback address")
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback server received %d request(s)", hits.Load())
	}
	if _, err := fetchJWKS(context.Background(), nil, srv.URL); err == nil {
		t.Fatal("fetchJWKS with the default client reached a loopback address")
	}
}

func TestResolveHTTPClient_InjectedClientIsUsedAsIs(t *testing.T) {
	custom := &http.Client{}
	if got := resolveHTTPClient(custom); got != HTTPDoer(custom) {
		t.Fatal("injected client was replaced")
	}
}
