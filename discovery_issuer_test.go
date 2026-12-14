package oidc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type slowDiscovery struct {
	calls   atomic.Int32
	release chan struct{}
}

func (d *slowDiscovery) Do(*http.Request) (*http.Response, error) {
	d.calls.Add(1)
	<-d.release
	return nil, errors.New("provider down")
}

func discoveryClient(t *testing.T, doer HTTPDoer) *oidcClient {
	t.Helper()
	c, err := NewClient(Config{Issuer: "https://issuer.example.com", ClientID: "id", ClientSecret: "s", RedirectURI: "https://app.example.com/cb", HTTPClient: doer})
	if err != nil {
		t.Fatal(err)
	}
	return c.(*oidcClient)
}

// S-103: one request per failure burst, and a caller can give up while it runs.
func TestDiscoveryIsSingleFlightWithBackoff(t *testing.T) {
	doer := &slowDiscovery{release: make(chan struct{})}
	c := discoveryClient(t, doer)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.loadDiscovery(context.Background())
		}()
	}
	for doer.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.loadDiscovery(ctx); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiter: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a waiter is stuck behind the in-flight request")
	}
	close(doer.release)
	wg.Wait()
	if _, err := c.loadDiscovery(context.Background()); err == nil {
		t.Fatal("expected the cached failure")
	}
	if got := doer.calls.Load(); got != 1 {
		t.Fatalf("%d discovery requests, want 1", got)
	}
	c.mu.Lock()
	c.retryAt = time.Time{} // backoff elapsed
	c.mu.Unlock()
	_, _ = c.loadDiscovery(context.Background())
	if got := doer.calls.Load(); got != 2 {
		t.Fatalf("%d discovery requests after backoff, want 2", got)
	}
}

func TestDiscoveryWithoutIssuerIsRejectedWhenNoneConfigured(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	env.issuer = "" // the document now advertises no issuer
	c, err := NewClient(Config{
		ClientID: env.clientID, RedirectURI: "https://app/cb", HTTPClient: env.server.Client(),
		DiscoveryURL: env.server.URL + "/.well-known/openid-configuration",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuthURL(context.Background(), "s", "n", "c"); err == nil || !strings.Contains(err.Error(), "no issuer") {
		t.Fatalf("err = %v", err)
	}
}

func idpDoer(body string, status int) HTTPDoer {
	return doerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}

func TestDiscoveryEndpointsMustBeHTTPS(t *testing.T) {
	doc := `{"issuer":"https://idp.example","authorization_endpoint":"https://idp.example/a","token_endpoint":"http://idp.example/token","jwks_uri":"https://idp.example/jwks"}`
	if _, err := fetchDiscovery(context.Background(), idpDoer(doc, 200), "https://idp.example/.well-known/openid-configuration"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("cleartext token endpoint accepted: %v", err)
	}
	doc = strings.Replace(doc, "http://idp.example/token", "https://idp.example/token", 1)
	if _, err := fetchDiscovery(context.Background(), idpDoer(doc, 200), "https://idp.example/x"); err != nil {
		t.Fatal(err)
	}
}
