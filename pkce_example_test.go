package oidc_test

import (
	"fmt"
	"strings"

	oidc "github.com/andywang2011/go-oidc"
)

// PKCE binds the authorization code to the client that asked for it. Generate
// a verifier when the login starts, keep it in the user's session, send only
// its S256 challenge to the identity provider, and present the verifier again
// at the exchange. An intercepted code is then useless on its own.
func ExampleGenerateCodeVerifier() {
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		panic(err)
	}

	challenge, err := oidc.CodeChallengeS256(verifier)
	if err != nil {
		panic(err)
	}

	// Both are URL-safe base64 with no padding, so they travel in a query
	// string unescaped.
	fmt.Println("verifier is unpadded base64url:", !strings.ContainsAny(verifier, "+/="))
	fmt.Println("challenge is unpadded base64url:", !strings.ContainsAny(challenge, "+/="))
	fmt.Println("verifier length within RFC 7636 43..128:",
		len(verifier) >= 43 && len(verifier) <= 128)

	// Every call returns fresh randomness: a verifier must never be reused.
	other, err := oidc.GenerateCodeVerifier()
	if err != nil {
		panic(err)
	}
	fmt.Println("each verifier differs:", verifier != other)

	// Output:
	// verifier is unpadded base64url: true
	// challenge is unpadded base64url: true
	// verifier length within RFC 7636 43..128: true
	// each verifier differs: true
}

// The challenge is a plain SHA-256 of the verifier's ASCII bytes, so it is
// reproducible: the same verifier always yields the same challenge, which is
// what lets the provider check the pair.
func ExampleCodeChallengeS256() {
	// A fixed verifier, for a reproducible result. Generate real ones with
	// GenerateCodeVerifier.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	challenge, err := oidc.CodeChallengeS256(verifier)
	if err != nil {
		panic(err)
	}
	fmt.Println(challenge)

	// Output: E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
}

// Microsoft's tenant becomes part of the issuer URL, so it is validated rather
// than interpolated blindly: only a tenant GUID, a verified domain or one of
// the multi-tenant aliases is accepted.
func ExampleNewMicrosoft() {
	_, err := oidc.NewMicrosoft(oidc.Config{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		RedirectURI:  "https://app.example/callback",
		TenantID:     "contoso.onmicrosoft.com",
	})
	fmt.Println("verified domain accepted:", err == nil)

	// A tenant that would alter the issuer's path is refused.
	_, err = oidc.NewMicrosoft(oidc.Config{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		RedirectURI:  "https://app.example/callback",
		TenantID:     "../../evil",
	})
	fmt.Println("path traversal refused:", err != nil)

	// Output:
	// verified domain accepted: true
	// path traversal refused: true
}
