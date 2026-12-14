# go-oidc AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 独立 module `github.com/andywang2011/go-oidc`：通用 OpenID Connect 授权码客户端（**新项目首选**，替代已废弃的 go-okta）。
- 不依赖其他 go-*（HTTP 可注入）；消费方：demo-app-api `auth.providers.*`。已发布 v0.2.0。

## Commands

```bash
go build ./... && go test ./...
go doc .
```

## API 概览（详见 doc.go / README）

| 入口 | 说明 |
|---|---|
| `NewClient(cfg) (Client, error)` | 通用 OIDC（Discovery + JWKS） |
| `NewGoogle / NewOkta / NewMicrosoft / NewApple(cfg)` | 提供商 preset（presets.go） |
| `NewAppleClientSecretGenerator(params[, signer])` | Apple ES256 `client_secret` 生成（可注入 signer） |
| `pkce.go` / `exchange.go` / `verify.go` / `jwks.go` / `httpdoer.go` | PKCE(S256)、token 交换、ID Token 校验、HTTP 注入点 |

## 设计约束（doc.go 为事实源）

- 授权码 + PKCE；ID Token 必须经 JWKS 验签 + iss/aud/azp/sub/exp/nonce 校验（安全语义，弱化即漏洞）。
- discovery 的各端点与 issuer 必须 https（仅回环可 http）；JWKS 的 RSA 密钥 ≥2048 位；不可用的 JWK 跳过而不是整体失败。
- HTTP doer 可注入 → httptest 单测；无 viper / 不读环境变量 / 无 `Fatal` / 无单例。
- 不映射调用方业务错误码（绑定/会话归 demo）。

## 改库规则

- `Client` 接口 / 校验语义变更 = 破坏性 → CHANGELOG + major；行为变更 → CHANGELOG + 提醒人打 tag。
- 不碰应用侧 go.mod、不加 replace。
- 测试：httptest 假 IdP 覆盖 discovery/JWKS 轮换/PKCE 校验失败/坏 token。
- README 仅四段；Quick start 与 `example_test.go` 逐字一致；导出标识符英文 godoc。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)
