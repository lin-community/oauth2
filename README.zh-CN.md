# oauth2

[English](README.md) | 简体中文

纯 Lin 实现的 Sans-IO OAuth 2.0（RFC 6749 / RFC 7636 PKCE / RFC 8628 Device Flow）与 OIDC Core 1.0 客户端，内置 JWKS 缓存、完整 ID Token 校验与轻量 TLS 1.3 HTTPS 传输层，适用于 [Lin](https://github.com/linlang-dev/lin) 语言。要求 Lin `>=0.22.0`。

## 特性

- **纯 Sans-IO 协议核心**：PKCE、授权 URL、Token 请求/响应、Discovery、JWKS 缓存与 OIDC 声明校验全部为无网络、可注入时钟/RNG 的确定性逻辑（`nowUnixSec`、`GeneratePkceS256WithBytes`、`GeneratePkceS256WithRng`、`JwksCache.NewAt`）。
- **仅 PKCE S256**：`GeneratePkceS256` 使用操作系统 CSPRNG 32 字节生成 43 字符 Base64URL `verifier`，并直接调用 `std.crypto.Sha256` 计算 Base64URL `challenge`；绝不生成 `plain`。`BuildAuthorizationUrl` 固定输出 `code_challenge_method=S256`，拒绝 `plain` 与保留参数覆盖。
- **State 与 Nonce**：`GenerateState`/`GenerateNonce` 生成 256-bit CSPRNG 值；`VerifyCallbackState` 与 `VerifyNonce` 使用 `ConstantTimeEqual` 恒定时间比较。
- **严格端点安全**：授权、Token、issuer、JWKS 与 redirect URL 强制 `https://`；明文 `http://localhost`/`http://127.0.0.1` 仅在 `OAuthConfig.allowInsecureLoopback = true` 时放行；拒绝 userinfo 与 fragment。
- **Token 授权模式**：`BuildTokenRequestForm` 支持 Authorization Code + PKCE、Client Credentials、Refresh Token 与 RFC 8628 Device Code；`ParseTokenResponse` 校验 `access_token`/`token_type`/`expires_in` 并将 RFC 6749 错误（`invalid_grant`、`invalid_client`、`slow_down`、`authorization_pending` 等）映射为结构化 `OAuthError`。
- **OIDC ID Token 全量校验**：`VerifyOidcIdToken` 强制精确 `iss`、`aud` 包含 `clientId`、多 audience 时 `azp == clientId`（只要存在 `azp` 即校验）、必需 `sub`/`exp`/`iat`、`exp`/`nbf`/`iat` 时钟偏移、恒定时间 `nonce`，以及存在时的零拷贝 `at_hash`（SHA-256/384/512；EdDSA 使用 SHA-512）。签名校验复用 `lin-community/jwt >=0.4.0`。
- **并发安全 `JwksCache`**：在多线程目标使用 `Mutex`（单线程目标如 `wasm32-wasi` 使用零开销单线程单元）保护缓存、TTL 过期与未知 `kid` 刷新；刷新尝试受 `minRefreshIntervalSec = 30` 冷却限流，防止 JWKS 端点缓存击穿。
- **轻量 HTTPS 客户端**：`OAuthClient` 基于 `lin-community/tls >=0.5.0` 的 `tls.HttpsRequestWithLimits`，默认开启证书与主机名校验，Token/Discovery/JWKS 端点拒绝重定向，并设置 256 KiB 响应体硬上限。

## 安装

```toml
[dependencies]
"lin-community/oauth2" = "0.2.6"
```

要求 Lin `>=0.22.0`。依赖：`lin-community/jwt >=0.4.0`、`lin-community/url >=0.2.0`、`lin-community/tls >=0.5.0`。

## 使用示例

```lin
import jwt
import oauth2

pub fun BuildLoginUrlExample() -> String ! oauth2.OAuthError {
	let cfg = oauth2.OAuthConfig{
		issuer: "https://issuer.example"
		authorizationEndpoint: "https://issuer.example/authorize"
		tokenEndpoint: "https://issuer.example/token"
		jwksUri: "https://issuer.example/jwks"
		clientId: "client-1"
		redirectUri: "https://app.example/callback"
		scopes: ["openid", "profile"]
	}
	let pkce = try oauth2.GeneratePkceS256()
	let state = try oauth2.GenerateState()
	let nonce = try oauth2.GenerateNonce()
	oauth2.BuildAuthorizationUrl(cfg, state, nonce, pkce.challenge, [:])
}

pub fun ExchangeAndVerifyExample(code: String, verifier: String, idToken: String, jwks: jwt.JwkSet) -> oauth2.OidcClaims ! oauth2.OAuthError {
	let cfg = oauth2.OAuthConfig{
		issuer: "https://issuer.example"
		authorizationEndpoint: "https://issuer.example/authorize"
		tokenEndpoint: "https://issuer.example/token"
		jwksUri: "https://issuer.example/jwks"
		clientId: "client-1"
		clientSecret: "s3cr3t"
		redirectUri: "https://app.example/callback"
	}
	let client = try oauth2.OAuthClient.New(cfg)
	let tokens = try client.ExchangeCode(code, verifier, cfg.redirectUri, jwt.NowUnixSec())
	let opts = oauth2.OidcVerifyOptions{
		issuer: "https://issuer.example"
		clientId: "client-1"
		nonce: "nonce-from-login"
		accessToken: tokens.accessToken
	}
	oauth2.VerifyOidcIdToken(tokens.idToken, jwks, opts, jwt.NowUnixSec())
}
```

## 安全说明

- **算法混淆 / `alg: none`**：`VerifyOidcIdToken` 将签名校验委托给 `jwt.VerifyWithJwks`，强制非空 `allowedAlgs`（默认非对称算法集合），拒收 `alg: none`、HS256 冒充 RSA 公钥混淆攻击、`crit` 头与 JWK `alg` 冲突。
- **重定向与 SSRF**：Token 端点绝不跟随重定向（HTTP 3xx 返回 `SecurityViolation`）；Discovery/JWKS 重定向同样拒收；Discovery 与所有端点强制 `https://`，明文环回需显式开启。
- **响应预算**：HTTP 响应体上限 256 KiB（`OAuthLimits.maxResponseBytes`），JWT 上限 16 KiB，JWKS 上限 256 KiB / 128 密钥；超限返回 `LimitExceeded`。
- **JWKS 防击穿**：未知 `kid` 刷新在缓存 `Mutex` 内受 `minRefreshIntervalSec`（默认 30 秒）限流；并发校验共享单次刷新。
- **`at_hash`**：ID Token 存在 `at_hash` 时必须与提供的 `accessToken` 匹配；存在 `at_hash` 但未提供 access token 时拒收。

## 性能基线

以下为 Apple Silicon（`aarch64-macos`、`Lin 0.22.0`、`--opt speed`、零 `unsafe`）下执行 `lin bench --opt speed --time 100ms --samples 3 .` 的前后对比：

| 基准 | v0.2.5 基线 | v0.2.6 优化后 | 变化 | B/op | 分配/op | 说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchBuildAuthUrlWithPkce` | 3.3 us | **2.0 us** | **-39.7%** | **412 B** | **2** | 查表查询转义 + 单额外参数零分配有序合并（`4 -> 2a`） |
| `BenchParseTokenResponse` | 923.1 ns | **657.8 ns** | **-28.7%** | **0 B** | **0** | 256 字节字符分类表 RFC 8259 零分配扫描器（`258.1 MB/s`） |
| `BenchVerifyOidcClaims` | 288.9 ns | **267.0 ns** | **-7.6%** | **0 B** | **0** | 内联受众检查 + 已匹配扩展声明跳过多余 `at_hash` 查找 |
| `BenchJwksCacheLookup` | 143.0 ns | **133.7 ns** | **-6.5%** | **0 B** | **0** | `Mutex[JwksCacheState]` 命中快路径 + >4 密钥 O(1) `kidIndex` |
| `BenchGeneratePkceS256` | 773.8 ns | **761.5 ns** | **-1.6%** | 96 B | 2 | 栈上 `Array[U8, 32]` OS CSPRNG + SHA-256 + Base64URL |
| `BenchVerifyOidcIdTokenEdDsa` | 294.6 us | **292.1 us** | **-0.8%** | — | — | 完整 Ed25519 验签（`jwt@0.4.5`）+ OIDC 声明 |

## 已知限制

- **传输范围**：`OAuthClient` 仅支持 `client_secret_post` 表单凭证（传输层不支持 `client_secret_basic`、mTLS、private_key_jwt/client assertions、DPoP、PAR、JAR；纯 Sans-IO 辅助函数 `BuildBasicAuthHeader` 已提供）；不提供 userinfo/logout 执行辅助函数。
- **重定向策略**：Token/Discovery/JWKS 端点所有 HTTP 3xx 均拒收，不提供跟随重定向选项。
- **JWKS 缓存持久化**：`JwksCache` 仅内存缓存，不支持磁盘持久化或后台刷新；刷新在 `Mutex` 内同步执行。
- **EdDSA 的 `at_hash`**：OIDC Core 未定义 EdDSA 的 `at_hash`；本实现为 `EdDSA` 使用 SHA-512（左 256 位），HS/RS/PS/ES 家族使用 SHA-256/384/512。
- **JSON 数字**：Token/Discovery/JWKS 响应使用严格 RFC 8259 解析；`expires_in` 与数值声明必须为整数（拒绝小数）。
- **单线程构建**：`JwksCache` 在 `BuildTarget.HAS_THREADS` 上使用 `Mutex`，在单线程目标（`!BuildTarget.HAS_THREADS`，如 `wasm32-wasi`）上使用零开销单线程单元；`OAuthClient` 依赖 `BuildTarget.HAS_NET`。

## 许可证

Apache-2.0
