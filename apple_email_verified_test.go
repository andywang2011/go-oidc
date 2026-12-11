package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAppleStringEmailVerifiedAccepted(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	env.issuer = IssuerApple

	sign := func(verified any) string {
		t.Helper()
		claims := jwt.MapClaims{
			"iss":            IssuerApple,
			"aud":            "com.example.app",
			"sub":            "001.abc",
			"exp":            time.Now().Add(time.Hour).Unix(),
			"iat":            time.Now().Unix(),
			"nonce":          "n",
			"email":          "u@example.com",
			"email_verified": verified,
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = env.kid
		signed, err := tok.SignedString(env.rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	client := env.newClient(t, func(c *Config) {
		c.ClientID = "com.example.app"
		c.DiscoveryURL = env.server.URL + "/.well-known/openid-configuration"
	})

	claims, err := client.VerifyIDToken(context.Background(), sign("true"), "n")
	if err != nil {
		t.Fatalf("string true: %v", err)
	}
	if !claims.EmailVerified {
		t.Fatal(`email_verified "true" did not set EmailVerified`)
	}

	claims, err = client.VerifyIDToken(context.Background(), sign("false"), "n")
	if err != nil {
		t.Fatalf("string false: %v", err)
	}
	if claims.EmailVerified {
		t.Fatal(`email_verified "false" set EmailVerified`)
	}

	claims, err = client.VerifyIDToken(context.Background(), sign(true), "n")
	if err != nil || !claims.EmailVerified {
		t.Fatalf("bool true: %+v %v", claims, err)
	}

	if _, err := client.VerifyIDToken(context.Background(), sign("yes"), "n"); err == nil {
		t.Fatal(`email_verified "yes" was accepted`)
	}
}
