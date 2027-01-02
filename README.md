# oauth2

English | [简体中文](README.zh-CN.md)

Pure-Lin Sans-IO OAuth 2.0 (RFC 6749 / RFC 7636 PKCE / RFC 8628 Device Flow) and OIDC Core 1.0 client with JWKS caching, full ID Token validation, and a thin TLS 1.3 HTTPS transport for the [Lin](https://github.com/linlang-dev/lin) programming language. Requires Lin `>=0.22.0`.

## Features

- **Pure Sans-IO Protocol Core**: All PKCE, authorization URL, token request/response, discovery, JWKS cache, and OIDC claim logic is deterministic, network-free, and clock/RNG injectable (`nowUnixSec`, `GeneratePkceS256WithBytes`, `GeneratePkceS256WithRng`, `JwksCache.NewAt`).
- **PKCE S256 Only**: `GeneratePkceS256` uses 32 bytes from the OS CSPRNG and emits a 43-character Base64URL `verifier` plus `Base64URL(SHA-256(verifier))` `challenge` via direct `std.crypto.Sha256`; only `S256` is produced. `BuildAuthorizationUrl` always emits `code_challenge_method=S256` and rejects `plain`/reserved parameter overrides.
- **State & Nonce**: `GenerateState` / `GenerateNonce` use 256-bit CSPRNG values; `VerifyCallbackState` and `VerifyNonce` use constant-time comparison (`ConstantTimeEqual`).
- **Strict Endpoint Security**: `https://` is required for authorization, token, issuer, JWKS, and redirect URLs; plaintext `http://localhost` / `http://127.0.0.1` is allowed only with `OAuthConfig.allowInsecureLoopback = true`. Userinfo and fragments are rejected.
- **Token Grants**: `BuildTokenRequestForm` supports authorization code + PKCE, client credentials, refresh token, and RFC 8628 device code grants with deterministic `url.Values` form encoding. `ParseTokenResponse` validates `access_token`/`token_type`/`expires_in` and maps RFC 6749 errors (`invalid_grant`, `invalid_client`, `slow_down`, `authorization_pending`, etc.) into structured `OAuthError` values.
- **OIDC ID Token Validation**: `VerifyOidcIdToken` enforces exact `iss`, `aud` contains `clientId`, `azp == clientId` for multi-audience tokens (and whenever present), required `sub`/`exp`/`iat`, `exp`/`nbf`/`iat` clock-skew checks, constant-time `nonce`, and zero-copy `at_hash` (SHA-256/384/512; EdDSA uses SHA-512) when present. Signature verification reuses `lin-community/jwt >=0.4.0`.
- **Concurrency-Safe `JwksCache`**: Protected by `Mutex` on threaded targets (and a zero-cost cell on single-threaded targets such as `wasm32-wasi`), covering cached JWKS, TTL expiry, and unknown-`kid` refresh. Refresh attempts are rate-limited by `minRefreshIntervalSec = 30`, preventing JWKS endpoint stampedes.
- **Thin HTTPS Client**: `OAuthClient` uses `lin-community/tls >=0.5.0` `tls.HttpsRequestWithLimits` with certificate + hostname verification, redirects rejected on token/discovery/JWKS endpoints, and a hard 256 KiB response body cap.

## Installation

```toml
[dependencies]
"lin-community/oauth2" = "0.2.6"
```

Requires Lin `>=0.22.0`. Dependencies: `lin-community/jwt >=0.4.0`, `lin-community/url >=0.2.0`, `lin-community/tls >=0.5.0`.

## Usage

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

## Security Notes

- **Algorithm Confusion / `alg: none`**: `VerifyOidcIdToken` delegates signature checks to `jwt.VerifyWithJwks` with a non-empty `allowedAlgs` list (asymmetric defaults), rejecting `alg: none`, HS256-with-RSA-public-key confusion, `crit` headers, and JWK `alg` conflicts.
- **Redirects & SSRF**: The token endpoint never follows redirects (HTTP 3xx returns `SecurityViolation`); discovery/JWKS redirects are also rejected. Discovery and all endpoints require `https://`; loopback plaintext requires explicit opt-in.
- **Response Budgets**: HTTP response bodies are capped at 256 KiB (`OAuthLimits.maxResponseBytes`), JWT tokens at 16 KiB, and JWKS at 256 KiB / 128 keys; oversized bodies are rejected with `LimitExceeded`.
- **JWKS Stampede Protection**: Unknown-`kid` refreshes are rate-limited by `minRefreshIntervalSec` (default 30s) under the cache `Mutex`; concurrent verifiers share a single refresh.
- **`at_hash`**: When present in an ID token, `at_hash` is required to match the provided `accessToken`; an `at_hash` without an access token is rejected.

## Performance Baselines

Measured with `lin bench --opt speed --time 100ms --samples 3 .` on Apple Silicon (`aarch64-macos`, `Lin 0.22.0`, `0 unsafe`):

| Benchmark | v0.2.5 Baseline | v0.2.6 Optimized | Delta | B/op | allocs/op | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchBuildAuthUrlWithPkce` | 3.3 us | **2.0 us** | **-39.7%** | **412 B** | **2** | lookup-table query escaper + 1-extra zero-alloc merge (`4 -> 2a`) |
| `BenchParseTokenResponse` | 923.1 ns | **657.8 ns** | **-28.7%** | **0 B** | **0** | 256-byte byte-class flat RFC 8259 scanner (`258.1 MB/s`) |
| `BenchVerifyOidcClaims` | 288.9 ns | **267.0 ns** | **-7.6%** | **0 B** | **0** | inline aud check + matched-extra fast skip of `at_hash` lookup |
| `BenchJwksCacheLookup` | 143.0 ns | **133.7 ns** | **-6.5%** | **0 B** | **0** | `Mutex[JwksCacheState]` fast hit path + O(1) `kidIndex` for >4 keys |
| `BenchGeneratePkceS256` | 773.8 ns | **761.5 ns** | **-1.6%** | 96 B | 2 | stack `Array[U8, 32]` OS CSPRNG + SHA-256 + Base64URL |
| `BenchVerifyOidcIdTokenEdDsa` | 294.6 us | **292.1 us** | **-0.8%** | — | — | full Ed25519 signature (`jwt@0.4.5`) + OIDC claims |

## Known Limitations

- **Transport Scope**: `OAuthClient` implements `client_secret_post` form credentials only (no `client_secret_basic` transport helper, mTLS, private_key_jwt/client assertions, DPoP, PAR, or JAR; `BuildBasicAuthHeader` is provided as a pure Sans-IO helper). No userinfo/logout execution helpers are provided.
- **Redirect Handling**: All HTTP 3xx responses on token, discovery, and JWKS endpoints are rejected; there is no redirect-following option.
- **JWKS Cache Persistence**: `JwksCache` is in-memory only; there is no disk persistence or background refresh. Cache refresh is synchronous under the `Mutex`.
- **`at_hash` for EdDSA**: OIDC Core does not define `at_hash` for EdDSA; this implementation uses SHA-512 (left 256 bits) for `EdDSA` and SHA-256/384/512 for HS/RS/PS/ES families.
- **JSON Numbers**: Token/discovery/JWKS responses use strict RFC 8259 parsing; `expires_in` and numeric claims must be integers (fractional numbers are rejected).
- **Single-Thread Builds**: `JwksCache` uses `Mutex` on `BuildTarget.HAS_THREADS` and a zero-cost cell on single-threaded targets (`!BuildTarget.HAS_THREADS`, e.g. `wasm32-wasi`); `OAuthClient` requires `BuildTarget.HAS_NET`.

## License

Apache-2.0
