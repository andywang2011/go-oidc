# go-oidc

OpenID Connect authorization-code client with PKCE, discovery, JWKS verification, and provider presets.

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-oidc.svg)](https://pkg.go.dev/github.com/andywang2011/go-oidc)
[![test](https://github.com/andywang2011/go-oidc/actions/workflows/test.yml/badge.svg)](https://github.com/andywang2011/go-oidc/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-oidc@latest
```

## Quick start

```go
// Two HTTP handlers: one starts the login, one receives the callback.
client, err := oidc.NewGoogle(oidc.Config{
	ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
	ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
	RedirectURI:  "https://app.example/callback",
})
if err != nil {
	return err
}

// Start: keep state, nonce and the PKCE verifier in the user's session,
// then redirect. state guards against CSRF, nonce binds the ID token.
verifier, err := oidc.GenerateCodeVerifier()
if err != nil {
	return err
}
challenge, err := oidc.CodeChallengeS256(verifier)
if err != nil {
	return err
}
url, err := client.AuthURL(ctx, state, nonce, challenge)
if err != nil {
	return err
}
http.Redirect(w, r, url, http.StatusFound)

// Callback: check that state matches the session, then exchange the code.
// Exchange verifies the ID token against the issuer's JWKS.
idToken, accessToken, err := client.Exchange(ctx, code, verifier)
if err != nil {
	return err
}
claims, err := client.VerifyIDToken(ctx, idToken, nonce)
if err != nil {
	return err
}
log.Printf("signed in: sub=%s email=%s", claims.Sub, claims.Email)
_ = accessToken
```

## Examples

Each directory under [`examples/`](examples) is a standalone program:

| Example | What it shows |
|---|---|
| [`authcode/`](examples/authcode) | a complete authorization-code flow with PKCE against a fake IdP started in-process, including discovery, JWKS verification and a rejected nonce |

```bash
cd examples && go run ./authcode
```

`example_test.go` additionally carries the compiled examples that render on pkg.go.dev.

## License

MIT — see [LICENSE](LICENSE).
