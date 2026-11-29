---
name: go-oidc-dev
description: >-
  Modify, extend, or fix the go-oidc library (OIDC authorization-code client:
  discovery, PKCE, JWKS verify, provider presets, Apple secret generator). Use
  when the user asks to change go-oidc itself or a defect is found. Not for
  demo-app-api provider wiring (that consumes this lib).
---

# go-oidc 库开发

事实以 [CLAUDE.md](../../../CLAUDE.md) 为单一事实源；通用规范见 [docs/GO_LIBS.md](../../../../docs/GO_LIBS.md)。

## Hard rules

- 安全语义不可弱化：ID Token 必须 JWKS 验签 + iss/aud/exp/nonce；PKCE S256 默认。放宽任一项 = 漏洞级变更，需 CHANGELOG + major + 人工评审。
- `Client` 接口与 exchange/verify 语义 = demo 契约 → 变更走 major。
- HTTP doer 注入点（httpdoer.go）保留供 httptest；无 viper/env/Fatal/单例。
- 不映射调用方业务错误码；提醒人打 tag；不碰应用侧 go.mod。

## 流程

1. 读 [doc.go](../../../doc.go) + `go doc .`。
2. 实现 + 测试（httptest 假 IdP：discovery/JWKS 轮换/PKCE 失败/坏 token/nonce）。
3. 同步 doc.go / example_test.go / CHANGELOG.md。
4. `go build ./... && go test ./...`。
5. 提醒打 tag。

## Done checklist

- [ ] 校验链完整未弱化
- [ ] 假 IdP 覆盖新行为
- [ ] CHANGELOG / example 已同步；已提醒打 tag
