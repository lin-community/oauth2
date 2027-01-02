# oauth2 Architecture (`0.2.6`)

> Pure-Lin (`0` `unsafe`, `0` FFI) Sans-IO OAuth 2.0 (RFC 6749, RFC 7636 PKCE, RFC 8628 Device Flow) and OpenID Connect Core 1.0 client with concurrency-safe JWKS caching, full ID Token verification, and a thin TLS 1.3 HTTPS transport. Requires `Lin >= 0.22.0`.

## 1. Acyclic DAG Layering & Dependencies

`oauth2` separates deterministic, network-free Sans-IO protocol logic from the thin `BuildTarget.HAS_NET` HTTPS client so core flows run cleanly on both native and `wasm32-wasi` targets:

```text
Layer 3 (Network Client) : src/client.lin (HAS_NET thin TLS 1.3 HTTPS transport)
Layer 2 (Protocol Core)  : src/oidc.lin, src/jwks_cache.lin, src/discovery.lin, src/auth_url.lin, src/token_form.lin, src/token_response.lin
Layer 1 (Primitives)     : src/pkce.lin, src/scope.lin, src/url_validate.lin, src/json_util.lin, src/types.lin, src/errors.lin
```

### Direct Registry Dependencies (`lin.toml`)
- `lin-community/jwt` (`>=0.4.0`): asymmetric JWS/JWKS signature verification (`VerifyWithJwks`), `JwkSet`, and `NowUnixSec()`.
- `lin-community/url` (`>=0.2.0`): RFC 3986 URL validation and deterministic `url.Values` form encoding.
- `lin-community/tls` (`>=0.5.0`): pure-Lin TLS 1.3 HTTPS requests (`tls.HttpsRequestWithLimits`) with certificate + hostname verification.

## 2. Core Protocol Flows & Contracts

1. **Deterministic Sans-IO Core**:
   - Clock and RNG are injectable (`nowUnixSec`, `GeneratePkceS256WithBytes`, `GeneratePkceS256WithRng`, `JwksCache.NewAt`) for 100% deterministic security testing.
   - `GeneratePkceS256` draws 32 CSPRNG bytes on stack (`Array[U8, 32]`), emitting 43-char Base64URL `verifier` and `S256` `challenge` via `std.crypto.Sha256`; `BuildAuthorizationUrl` enforces `code_challenge_method=S256` and rejects `plain` or reserved parameter overrides.
   - `GenerateState` / `GenerateNonce` emit 256-bit CSPRNG tokens verified via `ConstantTimeEqual`.
2. **Token Grants & Strict JSON Parsing (`src/token_form.lin`, `src/token_response.lin`, `src/json_util.lin`)**:
   - Supports authorization code + PKCE, client credentials, refresh token, and RFC 8628 device code grants.
   - Uses a zero-alloc 256-byte byte-class flat RFC 8259 scanner rejecting fractional numeric claims, mapping RFC 6749 error codes (`invalid_grant`, `invalid_client`, `slow_down`, `authorization_pending`) into typed `OAuthError` values.
3. **OIDC Core 1.0 ID Token Verification (`src/oidc.lin`)**:
   - Delegates cryptographic verification to `jwt.VerifyWithJwks` with a non-empty asymmetric `allowedAlgs` list (blocking `alg: none`, HS256/RSA key confusion, `crit` headers, and JWK `alg` conflicts).
   - Enforces exact `iss`, `aud` containing `clientId`, `azp == clientId` for multi-audience tokens (and whenever present), required `sub`/`exp`/`iat`, `exp`/`nbf`/`iat` skew checks, constant-time `nonce`, and `at_hash` verification (SHA-256/384/512; EdDSA uses SHA-512).
4. **Stampede-Protected `JwksCache` (`src/jwks_cache.lin`)**:
   - Uses `Mutex[JwksCacheState]` on `BuildTarget.HAS_THREADS` (and a zero-cost cell on single-threaded targets like `wasm32-wasi`), with O(1) `kidIndex` for >4 keys and `minRefreshIntervalSec = 30` rate-limiting unknown-`kid` refreshes.

## 3. Failure Degradation & Security Boundaries

- **HTTPS-Only & No Redirects**: All authorization, token, issuer, JWKS, and redirect URLs require `https://` without userinfo or fragments (`http://localhost`/`127.0.0.1` requires explicit `allowInsecureLoopback = true`). All HTTP 3xx redirects on token, discovery, and JWKS endpoints fail closed with `SecurityViolation`.
- **Hard Resource Caps (`OAuthLimits`)**: HTTP responses capped at `256 KiB` (`maxResponseBytes`), JWT tokens at `16 KiB`, and JWKS at `256 KiB` / `128` keys (`LimitExceeded` on overflow).
- **`at_hash` Binding**: An ID token containing `at_hash` without a matching `accessToken` is rejected fail-closed.

## 4. Explicit Non-Goals

- **No OAuth 2.0 Authorization Server / IdP implementation**: `oauth2` is strictly a relying-party / client library.
- **No `client_secret_basic` transport execution, mTLS, `private_key_jwt`, DPoP, PAR, or JAR in `OAuthClient`** (only `client_secret_post` transport plus pure Sans-IO `BuildBasicAuthHeader` helper; no userinfo/logout transport helpers).
- **No persistent or background-polling JWKS cache**: `JwksCache` is strictly in-memory with synchronous rate-limited refresh under `Mutex`.
