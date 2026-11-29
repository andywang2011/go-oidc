// Package oidc provides OpenID Connect authorization-code flow helpers with PKCE,
// discovery, and ID token verification, plus a provider/ subpackage for external
// login adapters (Google, Apple, WeChat, WeCom, …) and runtime registries.
//
// Design constraints:
//   - No viper, environment variables, or config file paths inside the library.
//   - No global singletons or log.Fatal; callers construct clients via New*.
//   - NewClient returns Client (client_iface.go) for mocks and dependency injection.
//   - HTTP transport is injectable through Config.HTTPClient / provider.Doer.
//   - Does not depend on other go-* modules; WeChat/Alipay miniapp adapters take
//     narrow ports implemented by the application.
//   - Apple Sign In client_secret (ES256 JWT) is supplied via ClientSecretProvider when needed.
//
// Scope note: despite the package name, provider/ covers non-OIDC platforms too
// (WeChat, Weibo, X, …). Core OIDC API in this root package is unchanged.
package oidc
