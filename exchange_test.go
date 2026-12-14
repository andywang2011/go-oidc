package oidc

import (
	"context"
	"strings"
	"testing"
)

func TestExchangeNonJSONErrorBodyReportsStatus(t *testing.T) {
	_, _, err := exchangeCode(context.Background(), idpDoer("<html>Bad Gateway</html>", 502), "https://idp.example/t",
		Config{ClientID: "c", RedirectURI: "https://app/cb"}, "code", "verifier")
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v", err)
	}
}
