# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-25

### Fixed

- Sign in with Apple, native code: the code is now redeemed as the bundle id it was issued to, without `redirect_uri`. Before, the Services ID was sent and Apple refused it. The client comes from the audience of the verified `id_token`; a code without `id_token` works only with at most one bundle id. The code and the `id_token` must belong to the same user.
- Sign in with Apple, web: `Exchange` returns the refresh token in `Profile.Credentials`. It was dropped, so the grant could not be revoked when an account was deleted. **Behaviour change:** store it encrypted, or ignore it.
- `AppleRevoker.Revoke` works for tokens of native apps: it asks as the Services ID and as every bundle id, because a token does not say which client it belongs to.

## [0.7.2] - 2026-12-16

### Documentation

- Added runnable `Example*` coverage for PKCE (`GenerateCodeVerifier`, `CodeChallengeS256` with the RFC 7636 test vector) and for `NewMicrosoft`'s tenant validation, which refuses a tenant that would alter the issuer URL.
- Added `examples/authcode`, a standalone program covering a scenario the README cannot show in one snippet. It is a separate module with a `replace` onto this checkout, and CI builds and vets it, so it cannot go stale.
- The README Quick start now shows how an application calls this library — construct a preset, redirect, exchange, verify — instead of the fake identity provider it used to open with. That IdP moved to `examples/authcode`, where it runs.
- `README.md` carries the standard badge row (pkg.go.dev, the `test` workflow, the licence), so the published repository states its build and licence status up front.
- The `Examples` section now states where runnable examples are, rather than asking the reader to go looking in the test files.
- The AI agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) are now in English, so a consumer's coding agent can read the architecture rules it is expected to follow. `scripts/check_no_han.py` no longer exempts them, and now also covers `.mdc` and `.sql`, so this cannot regress.
- Documented the `provider/` subpackage (the external-login Provider port, Registry and per-vendor adapters), which the agent context had omitted even though it is the larger half of the API surface.
- Agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) no longer link to monorepo files that are not published with this repository; those references are now plain text. The `.cursor/rules` glob matches this repository's own files instead of a path that only exists in the monorepo.
- Added the Keep a Changelog preamble.

## [0.7.1] - 2026-12-15

### Changed

- `github.com/golang-jwt/jwt/v5` v5.3.1 → v5.4.0 (ID token validation behaviour unchanged; all `alg`/`iss`/`aud`/`exp`/`nonce` tests pass).

## [0.7.0] - 2026-12-14

### Security

- ID token: `sub` must be non-empty, and `azp` is checked as OIDC Core 3.1.3.7 requires: with several audiences `azp` must be present, and whenever present it must equal the client id. **Behaviour change.**
- A discovery document without `issuer` is rejected when `Config.Issuer` is empty; before, the empty issuer made every token issuer acceptable (`tokenIssuerOK` also no longer accepts an empty expected issuer).
- The authorization, token and JWKS endpoints from discovery must be https (http only for loopback), and so must `Config.Issuer`. A client secret or authorization code can no longer be sent to a cleartext endpoint. **Behaviour change.**
- RSA keys from a JWKS must have at least 2048 bits and a sane public exponent (odd, at most 31 bits, at most 4 bytes).
- `NewMicrosoft` validates `TenantID` (GUID, `common`/`organizations`/`consumers`, or a domain name); it is interpolated into the issuer URL.
- `Config.Validate` requires the `openid` scope when `Scopes` is set.
- `provider.NewOIDCGeneric` validated nothing for a Microsoft `Tenant` (it was concatenated into the issuer URL); it now goes through `oidc.NewMicrosoft`, so an invalid tenant yields a nil provider.

### Fixed

- A JWKS entry the client cannot use (an `OKP` key, a weak RSA key) is skipped instead of failing the whole document, so one new key type at the provider no longer breaks every sign-in. A document with no usable key still fails and now says why.
- `AuthURL` keeps query parameters already present in the provider's authorization endpoint.
- A non-JSON error body from the token endpoint (proxy page) reports the HTTP status instead of a JSON decode error.
- `AppleClientSecretGenerator` fails with a clear error when TeamID, ClientID or KeyID is empty.
- `provider`: a rejected or expired code at GitHub, X, Weibo, WeChat and Facebook returns the new `ErrTokenExchange` instead of `ErrNotImplemented` ("flow not supported"). GitHub no longer turns an error document into subject `"0"`. **Callers that matched `ErrNotImplemented` for a failed code must match `ErrTokenExchange`.**

### Removed

- `provider/defaults` and `provider/oidcgeneric` (no consumers; global init-time registry). Use `provider.NewOIDCGeneric` and `provider.RegistryRuntime`.

### Internal

- `config_redact.go` merged into `config.go` (root and `provider`).
- `provider`: the generic OIDC provider shares `oidcProvider` with Google/Microsoft (its `Profile` now also carries `Raw`); `Doer` is an alias of `oidc.HTTPDoer`; per-platform config types and `Name*` keys moved next to their provider files.
- Tests regrouped by topic (the `review3_test.go` and `mock_test.go` files are gone).

## [0.6.0] - 2026-12-12

### Security

- The default HTTP client (used when `Config.HTTPClient` / `provider.Doer` is nil) is now SSRF-safe, built on `go-httplib` `NewSafeClient`: it refuses loopback, private, link-local and cloud-metadata addresses (re-checked at dial time against DNS rebinding), limits redirects and ignores proxy environment variables. Discovery documents and JWKS URIs come from the remote issuer, so this closes a server-side request forgery path. A client injected through `Config.HTTPClient` is used as is.
- Behaviour change: deployments that rely on the default client to reach an issuer on a private network or loopback must inject their own client.
- New dependency: `github.com/andywang2011/go-httplib` v0.4.0 (brings `go-logging`).

## [0.5.0] - 2026-12-12

### Added

- `String` / `GoString` on `Config` and every provider config (`OAuthConfig`, `FacebookConfig`, `MicrosoftConfig`, `AppleConfig`, `WeChatConfig`, `WeComConfig`, `XConfig`, `OIDCConfig`) mask client secrets and the Apple private key, so `%v` / `%+v` / `%#v` logging no longer leaks them.

### Removed

- The nested `examples` module (the PKCE snippet is covered by `example_test.go`), `CODE_OF_CONDUCT.md` and `CONTRIBUTING.md`.

### Changed

- `go` directive raised to 1.27.5; test files and names that carried review ids (`p1`, `S032`, `S103`, `S105`) now describe the behavior.

## [0.4.0] - 2026-12-11

### Added

- `PayloadVerifier` and `provider.AppleNotificationVerifier` verify Sign in with Apple server-to-server notifications (P2 B88).

### Added

- `NewKeySet` / `KeySet.Key`: cached JWKS key lookup for resource servers.
- `Config.JWKSMinRefreshInterval` (default 30s), `Config.JWKSMaxStale` (default 1h) and `Config.OnJWKSRefreshError`.

### Security

- Discovery is single-flight and runs without holding the client lock; a failure is cached with exponential backoff (1s to 30s).
- Microsoft multi-tenant issuers accept a token only when `tid` is a GUID.
- Minimum Go version is now 1.27.4 (GO-2026-6859, `net/http` `MaxBytesReader` crash).
- JWKS refreshes are single-flight and no longer hold the cache lock during the HTTP request. After a refresh that does not yield the requested `kid`, further unknown `kid`s are rejected without a fetch for `JWKSMinRefreshInterval`, so forged ID tokens cannot flood the identity provider. **Behaviour change:** a key rotated in during that window is rejected until it ends.
- **Behaviour change:** when a refresh fails, cached keys stay usable for up to `JWKSMaxStale` past their TTL (previously every login failed). Set it to a negative value to keep rejecting expired keys.
- The Facebook app secret is sent in the POST body, not the query string. WeChat and WeCom token calls stay GET as their documentation requires (not verified against the live platforms), so the secret is in the query: keep outbound proxy access logs protected. Provider HTTP errors keep only the host and status code; `url.Error` no longer includes the request URL. `errors.Is` still matches the underlying context error.
- ID token `email_verified` accepts a JSON bool and the strings `"true"` and `"false"` (Sign in with Apple). Any other value is rejected.
- Microsoft `common`, `organizations`, and `consumers` presets accept a discovery issuer of `https://login.microsoftonline.com/{tenantid}/v2.0`. ID tokens are checked against `tid` and are not accepted when `iss` is the literal alias. A specific tenant still requires an exact issuer match.
- **Breaking (provider):** WeChat mini-program `session_key` and Apple `refresh_token` are no longer placed in `Profile.Raw` (`"session_key"` / `"apple_refresh_token"`). Callers must read `Profile.Credentials.SessionKey` and `Profile.Credentials.RefreshToken` (`ProfileCredentials` is tagged `json:"-"` and redacted in `String`/`GoString` formatting).

## [0.3.1] - 2026-11-30


### Security

- ID token verification now requires `exp` (`jwt.WithExpirationRequired`) and applies a 60s leeway (`jwt.WithLeeway`) for clock skew.

## [0.3.0] - 2026-11-29

### Added

- `provider` package: Provider port (AuthURL / Exchange / VerifyNative), Registry, RegistryRuntime with ConfigSource fingerprint cache.
- Adapters: google, apple, microsoft, github, facebook, x, weibo, wechat, wecom, wechat_miniapp, alipay_miniapp.
- `provider/oidcgeneric` and `provider/defaults` factory registry.
- Miniapp adapters take narrow ports (no dependency on go-wechat / go-alipay).
- Default provider Doer uses a 10s timeout (not http.DefaultClient).

### Changed

- Core OIDC Client API unchanged.

## [0.2.0] - 2026-11-07

### Breaking

- See repository diff for API changes in this release (secure defaults, renamed packages where applicable, context-aware constructors).

### Security

- Hardened defaults: TLS, timeouts, body limits, PII redaction where logging applies.

### Fixed

- Bug fixes from the v0.2.0 hardening pass.

### Changed

- CI uses go-version-file; added race, staticcheck, govulncheck, golangci-lint (gosec).



- **BREAKING:** `Client.AuthURL` now takes `ctx` as its first argument.
- `VerifyIDToken` requires a non-empty nonce and a nonce claim in the ID token (`ErrNonceRequired`).
- JWKS keys are cached with a TTL (`Config.JWKSCacheTTL`, default 1h); an unknown `kid` triggers one refresh.
- Discovery and JWKS responses are limited to 4 MiB.
- Default HTTP client uses a 10s timeout instead of `http.DefaultClient`.

## [0.1.0]

- Initial release: PKCE helpers, OIDC discovery, JWKS ID token verification, token exchange.
- Provider presets: Google, Okta, Microsoft, Apple with `ClientSecretProvider` for Apple ES256 JWT.
