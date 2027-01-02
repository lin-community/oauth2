# oauth2 Roadmap (`0.2.6`)

## 1. Current Baseline (`v0.2.6` · `Lin >= 0.22.0`)

- Pure-Lin (`0` `unsafe`, `0` FFI) Sans-IO OAuth 2.0 + OIDC Core 1.0 client with concurrency-safe `JwksCache` and thin TLS 1.3 transport.
- Verified `Lin 0.22.0` (`aarch64-macos`, `--opt speed --time 100ms --samples 3`) benchmarks:
  - `BenchJwksCacheLookup`: `133.7 ns` (`0 B / 0 allocs`)
  - `BenchVerifyOidcClaims`: `267.0 ns` (`0 B / 0 allocs`)
  - `BenchParseTokenResponse`: `657.8 ns` (`258.1 MB/s`, `0 B / 0 allocs`)
  - `BenchGeneratePkceS256`: `761.5 ns` (`96 B / 2 allocs`)
  - `BenchBuildAuthUrlWithPkce`: `2.0 us` (`412 B / 2 allocs`)
  - `BenchVerifyOidcIdTokenEdDsa`: `292.1 us` (full Ed25519 signature + OIDC claims)

## 2. Staged Evolution

| Stage | Focus | Key Deliverables | Upstream Prerequisites |
| :--- | :--- | :--- | :--- |
| **Stage 1 (Current `0.2.x`)** | Zero-Alloc Sans-IO & OIDC Hardening | PKCE S256-only, OIDC `iss`/`aud`/`azp`/`nonce`/`at_hash`, `JwksCache` stampede guard, flat RFC 8259 scanner (`0 B`), TLS 1.3 redirect-blocking transport. | `jwt >= 0.4.0`, `url >= 0.2.0`, `tls >= 0.5.0` |
| **Stage 2 (`0.3.x`)** | Enterprise Client Auth Extensions | Optional `client_secret_basic` & `private_key_jwt` (RFC 7523) client authentication, Pushed Authorization Requests (PAR, RFC 9126), and Token Introspection/Revocation Sans-IO helpers. | `jwt` asymmetric signing helpers, `tls` mTLS client options |
| **Stage 3 (`1.0-rc`)** | Pre-1.0 Contract Freeze | Freeze `OAuthConfig`, `OAuthClient`, `JwksCache`, `OidcVerifyOptions`, and `OidcClaims` (`semver-check 0 breaking`), complete real-IdP interop & 24h `x86_64-linux` JWKS rotation soak. | `Lin 1.0`, `jwt` & `tls` `1.0-rc` |

## 3. Honest Grade Exit Criteria (C -> B -> A -> S)

- **Grade C**: Compiles `0` warnings on native & `wasm32-wasi`; passes Sans-IO unit tests.
- **Grade B**: Full OIDC claim/key-confusion/redirect/SSRF adversarial tests (`oauth2_oidc_test.lin`, `oauth2_net_test.lin`, `oauth2_stress_test.lin`), `0` `unsafe`/FFI.
- **Grade A**: All non-test `.lin <= 600L`, `0 Channel[Bool](1)`, `fmt`/`check`/`test` (def + `--opt speed` + `--race`) + `semver-check 0 breaking` + `publish --dry-run` PASS, zero-alloc `Lin 0.22.0` benchmarks, and complete Tier 2 docs (`README*.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `llms.txt`).
- **Grade S**: Sustained concurrent JWKS rotation & token-exchange fault-injection soak (`>= 60s` local + 24h `x86_64-linux` soak) with zero stampedes, zero leaks, and 100% security rejection parity.
