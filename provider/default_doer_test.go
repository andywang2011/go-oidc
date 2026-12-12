package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveDoer_DefaultRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := resolveDoer(nil).Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("default doer reached a loopback address")
	}
}
