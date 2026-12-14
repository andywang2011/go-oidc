package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func (e *testOIDCEnv) signClaims(t *testing.T, c idTokenClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = e.kid
	s, err := tok.SignedString(e.rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *testOIDCEnv) claims(aud []string, azp, sub string) idTokenClaims {
	return idTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: e.issuer, Subject: sub, Audience: aud,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Nonce: "n1", Azp: azp,
	}
}

func TestVerifyIDToken_AuthorizedPartyAndSubject(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	c := env.newClient(t, nil)
	ctx := context.Background()
	cases := []struct {
		name string
		c    idTokenClaims
		ok   bool
	}{
		{"single aud, no azp", env.claims([]string{env.clientID}, "", "u1"), true},
		{"single aud, azp is us", env.claims([]string{env.clientID}, env.clientID, "u1"), true},
		{"two aud, azp is us", env.claims([]string{env.clientID, "other"}, env.clientID, "u1"), true},
		{"two aud, no azp", env.claims([]string{env.clientID, "other"}, "", "u1"), false},
		{"two aud, azp is other", env.claims([]string{env.clientID, "other"}, "other", "u1"), false},
		{"single aud, azp is other", env.claims([]string{env.clientID}, "other", "u1"), false},
		{"empty subject", env.claims([]string{env.clientID}, "", ""), false},
	}
	for _, tc := range cases {
		_, err := c.VerifyIDToken(ctx, env.signClaims(t, tc.c), "n1")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
