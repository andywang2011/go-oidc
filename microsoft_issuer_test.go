package oidc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestMicrosoftMultiTenantIssuer(t *testing.T) {
	const tid = "11111111-2222-3333-4444-555555555555"
	for _, tenant := range []string{"", "organizations", "consumers"} {
		name := tenant
		if name == "" {
			name = "common"
		}
		t.Run(name, func(t *testing.T) {
			env := newTestOIDCEnv(t)
			defer env.close()
			env.issuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
			client, err := NewMicrosoft(Config{
				ClientID:     env.clientID,
				RedirectURI:  "https://app/cb",
				TenantID:     tenant,
				DiscoveryURL: env.server.URL + "/.well-known/openid-configuration",
				HTTPClient:   env.server.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.AuthURL(context.Background(), "state", "n", "challenge"); err != nil {
				t.Fatalf("AuthURL: %v", err)
			}

			good := env.signMap(t, jwt.MapClaims{
				"iss":   "https://login.microsoftonline.com/" + tid + "/v2.0",
				"aud":   env.clientID,
				"sub":   "user",
				"exp":   time.Now().Add(time.Hour).Unix(),
				"nonce": "n",
				"tid":   tid,
			})
			if _, err := client.VerifyIDToken(context.Background(), good, "n"); err != nil {
				t.Fatalf("token with tid: %v", err)
			}

			literal := env.signMap(t, jwt.MapClaims{
				"iss":   "https://login.microsoftonline.com/" + name + "/v2.0",
				"aud":   env.clientID,
				"sub":   "user",
				"exp":   time.Now().Add(time.Hour).Unix(),
				"nonce": "n",
				"tid":   tid,
			})
			if _, err := client.VerifyIDToken(context.Background(), literal, "n"); err == nil {
				t.Fatalf("literal %s issuer was accepted", name)
			}

			mismatch := env.signMap(t, jwt.MapClaims{
				"iss":   "https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/v2.0",
				"aud":   env.clientID,
				"sub":   "user",
				"exp":   time.Now().Add(time.Hour).Unix(),
				"nonce": "n",
				"tid":   tid,
			})
			if _, err := client.VerifyIDToken(context.Background(), mismatch, "n"); err == nil {
				t.Fatal("tid that does not match iss was accepted")
			}
		})
	}
}

func TestMicrosoftSpecificTenantRejectsTemplateIssuer(t *testing.T) {
	env := newTestOIDCEnv(t)
	defer env.close()
	env.issuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
	client, err := NewMicrosoft(Config{
		ClientID:     env.clientID,
		RedirectURI:  "https://app/cb",
		TenantID:     "11111111-2222-3333-4444-555555555555",
		DiscoveryURL: env.server.URL + "/.well-known/openid-configuration",
		HTTPClient:   env.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.AuthURL(context.Background(), "state", "n", "challenge")
	if err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("specific tenant should reject the template issuer, got %v", err)
	}
}

func (e *testOIDCEnv) signMap(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = e.kid
	signed, err := tok.SignedString(e.rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
