# oauth2

English | [简体中文](README.zh-CN.md)

Pure-Lin Sans-IO OAuth 2.0 (RFC 6749 / RFC 7636 PKCE / RFC 8628 Device Flow) and OIDC Core 1.0 client with JWKS caching, full ID Token validation, and a thin TLS 1.3 HTTPS transport for the [Lin](https://github.com/linlang-dev/lin) programming language. Requires Lin `>=0.22.0`.

## Features

- **Pure Sans-IO Protocol Core**: All PKCE, authorization URL, token request/response, discovery, JWKS cache, and OIDC claim logic is deterministic, network-free, and clock/RNG injectable (`nowUnixSec`, `GeneratePkceS256WithBytes`, `GeneratePkceS256WithRng`, `JwksCache.NewAt`).
- **PKCE S256 Only**: `GeneratePkceS256` uses 32 bytes from the OS CSPRNG and emits a 43-character Base64URL `verifier` plus `Base64URL(SHA-256(verifier))` `challenge` via direct `std.hash.Sha256`; only `S256` is produced. `BuildAuthorizationUrl` always emits `code_challenge_method=S256` and rejects `plain`/reserved parameter overrides.
- **State & Nonce**: `GenerateState` / `GenerateNonce` use 256-bit CSPRNG values; `VerifyCallbackState` and `VerifyNonce` use constant-time comparison (`ConstantTimeEqual`).
- **Strict Endpoint Security**: `https://` is required for authorization, token, issuer, JWKS, and redirect URLs; plaintext `http://localhost` / `http://127.0.0.1` is allowed only with `OAuthConfig.allowInsecureLoopback = true`. Userinfo and fragments are rejected.
- **Token Grants**: `BuildTokenRequestForm` supports authorization code + PKCE, client credentials, refresh token, and RFC 8628 device code grants with deterministic `url.Values` form encoding. `ParseTokenResponse` validates `access_token`/`token_type`/`expires_in` and maps RFC 6749 errors (`invalid_grant`, `invalid_client`, `slow_down`, `authorization_pending`, etc.) into structured `OAuthError` values.
- **OIDC ID Token Validation**: `VerifyOidcIdToken` enforces exact `iss`, `aud` contains `clientId`, `azp == clientId` for multi-audience tokens (and whenever present), required `sub`/`exp`/`iat`, `exp`/`nbf`/`iat` clock-skew checks, constant-time `nonce`, and zero-copy `at_hash` (SHA-256/384/512; EdDSA uses SHA-512) when present. Signature verification reuses `lin-community/jwt >=0.4.0`.
- **Concurrency-Safe `JwksCache`**: A `Channel[Bool]` semaphore protects cached JWKS, TTL expiry, and unknown-`kid` refresh. Refresh attempts are rate-limited by `minRefreshIntervalSec = 30`, preventing JWKS endpoint stampedes.
- **Thin HTTPS Client**: `OAuthClient` uses `lin-community/tls >=0.5.0` `tls.HttpsRequestWithLimits` with certificate + hostname verification, redirects rejected on token/discovery/JWKS endpoints, and a hard 256 KiB response body cap. In `0.2.2`, deprecated `std` APIs were migrated, duplicate URL parsing was removed, token form encoding uses a direct sorted builder, and OIDC claim checks use single lookups.

## Installation

```toml
[dependencies]
"lin-community/oauth2" = "0.2.4"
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
- **JWKS Stampede Protection**: Unknown-`kid` refreshes are rate-limited by `minRefreshIntervalSec` (default 30s) under the cache semaphore; concurrent verifiers share a single refresh.
- **`at_hash`**: When present in an ID token, `at_hash` is required to match the provided `accessToken`; an `at_hash` without an access token is rejected.

## Performance Baselines

Measured with `lin bench . --samples 5 --time 200ms` on Apple Silicon (`aarch64-macos`, `Lin 0.22.0-rc.1`, `--opt speed`, `0 unsafe`):

| Benchmark | v0.2.3 Baseline | v0.2.4 Optimized | Speedup | B/op | allocs/op | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchParseTokenResponse` | 3.3 us | **903.0 ns** | **3.65×** | **0 B** | **0** | zero-alloc single-pass RFC 8259 flat scanner (`188.0 MB/s`) |
| `BenchBuildAuthUrlWithPkce` | 10.8 us | **3.2 us** | **3.38×** | 586 B | 4 | zero-alloc URL validator + single-pass sorted query builder (`32 -> 4a`) |
| `BenchGeneratePkceS256` | 944.4 ns | **750.7 ns** | **1.26×** | 97 B | 2 | stack `Array[U8, 32]` OS CSPRNG + SHA-256 + Base64URL (`4 -> 2a`) |
| `BenchJwksCacheLookup` | 171.6 ns | **141.8 ns** | **1.21×** | 0 B | 0 | lock fast path + O(1) `kidIndex` for >4 keys |
| `BenchVerifyOidcClaims` | 295.7 ns | **268.5 ns** | **1.10×** | 0 B | 0 | single-aud & empty-extra fast paths |
| `BenchVerifyOidcIdTokenEdDsa` | 385.6 us | **361.4 us** | **1.07×** | 3.7 KB | 31 | full Ed25519 signature (`jwt`) + OIDC claims |

## Known Limitations

- **Transport Scope**: `OAuthClient` implements `client_secret_post` form credentials only (no `client_secret_basic`, mTLS, private_key_jwt/client assertions, DPoP, PAR, or JAR). No userinfo/logout execution helpers are provided.
- **Redirect Handling**: All HTTP 3xx responses on token, discovery, and JWKS endpoints are rejected; there is no redirect-following option.
- **JWKS Cache Persistence**: `JwksCache` is in-memory only; there is no disk persistence or background refresh. Cache refresh is synchronous under the semaphore.
- **`at_hash` for EdDSA**: OIDC Core does not define `at_hash` for EdDSA; this implementation uses SHA-512 (left 256 bits) for `EdDSA` and SHA-256/384/512 for HS/RS/PS/ES families.
- **JSON Numbers**: Token/discovery/JWKS responses use strict RFC 8259 parsing; `expires_in` and numeric claims must be integers (fractional numbers are rejected).
- **Single-Thread Builds**: `JwksCache` uses `Channel[Bool]` semaphores unconditionally; non-threaded targets are not a CI target for this package.

## License

Apache-2.0
