package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// P2 B88: a server notification is only believed when signed by the issuer for us.
func TestVerifySignedPayload(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	c := env.newClient(t, nil)
	v, ok := c.(PayloadVerifier)
	if !ok {
		t.Fatal("client cannot verify payloads")
	}
	claims := func(mod func(jwt.MapClaims)) string {
		m := jwt.MapClaims{"iss": env.issuer, "aud": env.clientID, "iat": time.Now().Unix(), "events": `{"type":"consent-revoked"}`}
		if mod != nil {
			mod(m)
		}
		return env.signMap(t, m)
	}
	got, err := v.VerifySignedPayload(context.Background(), claims(nil))
	if err != nil || got["events"] != `{"type":"consent-revoked"}` {
		t.Fatalf("%v %v", got, err)
	}
	for name, raw := range map[string]string{
		"garbage":  "a.b.c",
		"audience": claims(func(m jwt.MapClaims) { m["aud"] = "someone-else" }),
		"issuer":   claims(func(m jwt.MapClaims) { m["iss"] = "https://evil.example" }),
		"old":      claims(func(m jwt.MapClaims) { m["iat"] = time.Now().Add(-48 * time.Hour).Unix() }),
		"no iat":   claims(func(m jwt.MapClaims) { delete(m, "iat") }),
		"id token": claims(func(m jwt.MapClaims) { delete(m, "events") }),
	} {
		if _, err := v.VerifySignedPayload(context.Background(), raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
