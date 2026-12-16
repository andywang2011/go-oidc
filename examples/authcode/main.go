// Command authcode runs a complete OpenID Connect authorization-code flow with
// PKCE against a fake identity provider started in this process, so it needs no
// credentials and no network.
//
// It exists because the flow spans two HTTP round trips and an out-of-band
// redirect, which a README snippet cannot show end to end:
//
//	go run ./authcode
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"time"

	oidc "github.com/andywang2011/go-oidc"
	"github.com/golang-jwt/jwt/v5"
)

const (
	clientID = "demo-client"
	state    = "state-from-session"
	nonce    = "nonce-from-session"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	idp, err := startFakeIdP()
	if err != nil {
		return err
	}
	defer idp.Close()

	// A real application uses oidc.NewGoogle, oidc.NewMicrosoft or
	// oidc.NewOkta and never injects an HTTP client. The default client
	// refuses private and loopback addresses, because discovery and JWKS
	// URLs come from the remote issuer, so reaching this in-process IdP
	// requires handing the client over explicitly.
	client, err := oidc.NewClient(oidc.Config{
		ClientID:     clientID,
		ClientSecret: "demo-secret",
		Issuer:       idp.URL,
		RedirectURI:  "https://app.example/callback",
		HTTPClient:   idp.Client(),
	})
	if err != nil {
		return fmt.Errorf("new client: %w", err)
	}

	ctx := context.Background()

	// Step 1 — the login handler. Keep verifier, state and nonce in the
	// user's session, then redirect to the returned URL.
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		return fmt.Errorf("verifier: %w", err)
	}
	challenge, err := oidc.CodeChallengeS256(verifier)
	if err != nil {
		return fmt.Errorf("challenge: %w", err)
	}
	authURL, err := client.AuthURL(ctx, state, nonce, challenge)
	if err != nil {
		return fmt.Errorf("auth url: %w", err)
	}
	fmt.Println("1. redirect the browser to:")
	fmt.Println("  ", authURL)

	// Step 2 — the callback handler. The IdP sends back `code` and `state`;
	// compare state with the session before spending the code.
	code := "authorization-code-from-idp"
	fmt.Println("2. callback arrives with state and code; state matches the session")

	// Step 3 — exchange. The library verifies the ID token signature against
	// the issuer's JWKS and checks iss, aud, exp and nonce.
	idToken, accessToken, err := client.Exchange(ctx, code, verifier)
	if err != nil {
		return fmt.Errorf("exchange: %w", err)
	}
	claims, err := client.VerifyIDToken(ctx, idToken, nonce)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}

	fmt.Println("3. exchanged and verified:")
	fmt.Printf("   sub=%s email=%s verified=%t\n", claims.Sub, claims.Email, claims.EmailVerified)
	fmt.Printf("   access token: %s\n", accessToken)

	// A replayed or tampered nonce must fail. This is the security property
	// the library exists to enforce, so the example asserts it.
	if _, err := client.VerifyIDToken(ctx, idToken, "wrong-nonce"); err == nil {
		return fmt.Errorf("a mismatched nonce was accepted; that is a bug")
	}
	fmt.Println("4. a mismatched nonce is rejected, as it must be")

	return nil
}

// startFakeIdP serves the four endpoints the client needs: discovery, JWKS and
// token (authorize is only ever opened by a browser, so it is not implemented).
func startFakeIdP() (*httptest.Server, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	var issuer string
	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/jwks",
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "kid-1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":            issuer,
			"sub":            "user-1",
			"aud":            clientID,
			"exp":            time.Now().Add(time.Hour).Unix(),
			"iat":            time.Now().Unix(),
			"nonce":          nonce,
			"email":          "user@example.com",
			"email_verified": true,
		})
		tok.Header["kid"] = "kid-1"
		idToken, err := tok.SignedString(key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "access-token-value",
			"id_token":     idToken,
			"token_type":   "Bearer",
		})
	})

	srv := httptest.NewServer(mux)
	issuer = srv.URL
	return srv, nil
}
