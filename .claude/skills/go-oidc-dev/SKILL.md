---
name: go-oidc-dev
description: >-
  Modify, extend, or fix the go-oidc library (OIDC authorization-code client:
  discovery, PKCE, JWKS verify, provider presets, Apple secret generator, and
  the provider/ external-login adapters). Use when the user asks to change
  go-oidc itself or a defect is found. Not for demo-app-api provider wiring
  (that consumes this lib).
---

# Working on the go-oidc library

[CLAUDE.md](../../../CLAUDE.md) is the single source of truth; the
contributor rules are in [CONTRIBUTING.md](../../../CONTRIBUTING.md).

## Hard rules

- Security semantics must not be weakened: an ID Token must be verified against JWKS and checked for `iss`, `aud`, `exp` and `nonce`; PKCE S256 is the default. Relaxing any one of these is a vulnerability-grade change and needs a CHANGELOG entry, a major version, and human review.
- The `Client` interface and the exchange and verify semantics are contracts with demo → a change there goes through a major version.
- Keep the HTTP doer injection point (`httpdoer.go`) for httptest. No viper, no environment reads, no Fatal, no singletons.
- The library does not map the caller's business error codes. Ask the maintainer to tag; do not touch the application side's `go.mod`.

## Procedure

1. Read [doc.go](../../../doc.go) and `go doc .`; for adapter work, also `go doc ./provider`.
2. Implement, with tests against an httptest fake IdP: discovery, JWKS rotation, PKCE failure, a malformed token, and nonce handling.
3. Keep `doc.go`, `example_test.go` and `CHANGELOG.md` in step.
4. Run `go build ./... && go test ./...`.
5. Ask the maintainer to tag.

## Done checklist

- [ ] The verification chain is complete and has not been weakened
- [ ] The fake IdP covers the new behaviour
- [ ] CHANGELOG and examples are in step, and a tag has been requested
