# go-oidc AI development context

> Single source of truth. `AGENTS.md` is a symlink to this file.
> This repository is self-contained: every rule that binds a change to it is in
> this file, in [CONTRIBUTING.md](CONTRIBUTING.md) and in [doc.go](doc.go). The
> monorepo this library is developed in holds a wider authoring standard and a
> module index, but neither is published here and nothing here depends on them.

## Scope

- Standalone module `github.com/andywang2011/go-oidc`: a general OpenID Connect authorization-code client.
- Depends on go-httplib; the default outbound client is the SSRF-safe one, replaceable by injecting `Config.HTTPClient`. `git tag` and the CHANGELOG are authoritative for versions.

## Commands

```bash
go build ./... && go test ./...
go doc .
go doc ./provider
```

## API overview (see doc.go / README for detail)

| Entry point | Notes |
|---|---|
| `NewClient(cfg) (Client, error)` | Generic OIDC (discovery plus JWKS) |
| `NewGoogle` / `NewOkta` / `NewMicrosoft` / `NewApple(cfg)` | Provider presets (`presets.go`) |
| `NewAppleClientSecretGenerator(params[, signer])` | Apple ES256 `client_secret` generation, with an injectable signer |
| `pkce.go` / `exchange.go` / `verify.go` / `jwks.go` / `httpdoer.go` | PKCE (S256), token exchange, ID Token verification, and the HTTP injection point |

Subpackage `provider/`: the unified external-login Provider port, `Registry` and `RegistryRuntime`, adapters for Google, Apple, Microsoft, GitHub, Facebook, X, Weibo, WeChat, WeCom and the WeChat mini program, plus `oidcgeneric` and `defaults`. This is the larger half of the API surface — read its `doc.go` before changing anything there.

## Design constraints (doc.go is the source of truth)

- Authorization code plus PKCE. An ID Token must be verified against JWKS and checked for `iss`, `aud`, `azp`, `sub`, `exp` and `nonce`. These are security semantics: weakening any of them is a vulnerability.
- Every discovery endpoint and the issuer must be https (http only for loopback). RSA keys in the JWKS must be at least 2048 bits. An unusable JWK is skipped rather than failing the whole set.
- The HTTP doer is injectable, which is what makes httptest unit tests possible. No viper, no environment reads, no `Fatal`, no singletons.
- The library does not map the caller's business error codes; binding and sessions belong to demo.

## Rules for changing this library

- A change to the `Client` interface or to verification semantics is breaking → CHANGELOG plus a major version. A behaviour change → CHANGELOG, then ask the maintainer to tag.
- Do not touch the application side's `go.mod` and do not add a `replace`.
- Tests: an httptest fake IdP covering discovery, JWKS rotation, PKCE verification failure and a malformed token.
- The README has exactly four sections (Install / Quick start / Examples / License). The Quick start shows how an application actually calls the library and must contain no test scaffolding (no `httptest`, no fake server, no recorder); `example_test.go` carries the compiled proof, and the two no longer have to match word for word. Every exported identifier carries English godoc.
- `examples/` is a separate module with a `replace` onto this checkout, and CI builds and vets it. A change to the API used by `examples/authcode` must update that program in the same commit, or CI fails. Verify with `cd examples && go vet ./... && go run ./authcode`.

## Document index

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [CONTRIBUTING.md](CONTRIBUTING.md)
