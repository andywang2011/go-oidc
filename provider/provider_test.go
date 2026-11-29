package provider

import (
	"net/http"
	"testing"
)

func TestResolveDoerDefault(t *testing.T) {
	got := resolveDoer(nil)
	c, ok := got.(*http.Client)
	if !ok || c.Timeout != DefaultHTTPTimeout {
		t.Fatalf("expected timed http.Client, got %#v", got)
	}
	custom := &http.Client{}
	if resolveDoer(custom) != custom {
		t.Fatal("expected custom doer to be returned")
	}
}

func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "", "x"); got != "x" {
		t.Fatalf("got %q", got)
	}
	if got := firstNonEmpty("", ""); got != "" {
		t.Fatalf("got %q", got)
	}
}
