# E06-T05 Security Review: Token, Key, and Secret Handling (2026-12-03, autopilot run 7)

Scope: CONTEXT §1 ("never log, return, or persist in plain text a password, token, OTP code, API key secret, signing key, or recovery code; comparisons are constant-time; secrets stored only as salted digests or encrypted values"). Method: targeted searches of `src/main/java` and `src/main/resources` plus the existing assertions; not a penetration test. Source state: `sandbox/main` after E06-T04.

## Checked and found as required

| Area | Evidence |
| --- | --- |
| Constant-time comparison | Every secret/digest comparison uses `MessageDigest.isEqual`: OTP code hash (`OtpChallengeService`), token digests (`TokenDigester`), KEK fingerprint (`SigningKeyEncryptor`), API-key digest (`ApiKeyService`), TOTP code (`TotpCodec`). The other `.equals` hits are enum code lookups. Device tokens, step-up proofs, invite tokens and refresh tokens are looked up by their SHA-256/HMAC digest (an indexed equality on a hash, not on the secret). |
| Randomness | Secrets come from `SecureRandom` (OTP, TOTP, device token, invite token, machine-client secret, signing-key IV, API key, step-up proof); no `Random` or `Math.random` in `src/main`. |
| Storage | Tokens: HMAC-SHA-256 digests (`TokenDigester`); client secrets: bcrypt (`{noop}` refused, `V008` CHECK); signing keys: AES-256-GCM under the KEK; TOTP secrets: AES-256-GCM; recovery codes, OTP codes, device and invite tokens, API keys, step-up proofs: digests only; rate-limit subjects: digest. |
| Logging | No log statement carries a token, secret, OTP, signature, or raw address; matches of "code=" are error codes. Identifiers go through `LogSafe.id`; every operator-relevant event is asserted by `LogCapture` tests (`assertNotContains` of the secret in the services' tests). |
| `toString` | Every DTO/record that carries a secret has a redacting `toString` (InviteContext, TotpEnrollment, StepUpProof, IssuedDevice, CreatedApiKey, MachineClientCredentials, the step-up and phone bodies, RecoveryCodes, ...). Two package-private records lacked one (see F2) and are fixed in this run. |
| Configuration | No secret has a default in `application*.properties`; startup fails for missing/short MFA, OTP, digest, KEK values and a blank database password with `prod` (E06-T01); the dev OTP sink, the `mock` upstream and the login-test client are refused with `prod`. |
| Cookies | `IAM_SESSION`: `HttpOnly`, `SameSite=Lax`, `Secure` with `prod`; `IAM_DEVICE`: `HttpOnly`, `SameSite=Lax`, path `/oauth2`. |
| CSRF | Disabled only on the stateless chain 3 and the last chain (bearer/no session); on for chain 2 (sign-in pages). |
| SQL | Concatenated SQL builds only from constant column lists; all values are bound parameters. |
| Abuse controls | E06-T03 (per-address limits, WARNING on exceed), OTP send limits, TOTP lockout, refresh-token reuse detection. |

## Findings

| # | Finding | Severity | Tracked as |
| --- | --- | --- | --- |
| F1 | `IAM_DEVICE` is `Secure` only when `request.isSecure()`; behind a TLS-terminating proxy without `server.forward-headers-strategy` the container sees plain HTTP, so the cookie is not `Secure`; the same setting decides which address the rate limits count. | medium (deployment) | **Fixed (run 8, user decision 2026-12-03):** `server.forward-headers-strategy=framework` with `TrustedProxyForwardedHeaderFilter`; forwarded headers only from `IAM_TRUSTED_PROXIES` (none by default; loopback with `dev`). `framework` over `native` because Jetty's `native` customizer and Spring's filter both trust every peer, and only the Spring filter can be replaced by a gated subclass. Tests: `TrustedProxyForwardedHeaderFilterTest` (7), `ProxyTrust{Untrusted,Trusted}PostgresTest`. |
| F2 | `OtpChallengeService.Prepared` (carries the OTP) and `ApiKeyService.Parsed` (carries the key secret) had the default record `toString`. Nothing logged them. | low | Fixed in this run (redacting `toString`). |
| F3 | Chain 3 logs the request path of a rejected call (`sso.rest.request.unauthenticated ... path=`). The REST routes carry ids, never secrets, but a future route with a secret in its path would leak. | low | Rule: no route may take a secret in its path or query; checked by this review and to be re-checked when a route is added. |
| F4 | Fixed-window limits allow up to twice the limit across a window edge. | low | Accepted (confirmed by user decision 2026-12-03, E06-T03 brief). |
| F5 | `getRemoteAddr()` keying lets many users behind one NAT share a counter; the defaults (30/min sign-in, 120/min token) are generous but unmeasured. | low | Tune after production traffic; per-client limits on the token endpoint if needed. |
| F6 | Load test of the token and JWKS endpoints not run. | n/a | DEFERRED (below). |

## Load test: DEFERRED

`DEFERRED: load test (resource check: MemAvailable=3437896 kB, SwapFree=5352 kB, nproc=12, loadavg 7.66 8.13 9.71, df /workspace 350G free, cgroup memory.max=4294967296 memory.current=395472896 cpu.max=300000 100000)`. The 1-minute load average (7.66) is above 0.6 × nproc (7.2), swap is nearly exhausted, and no load tool (k6, ab, wrk, hey) is installed. Run later on the host: token endpoint (client credentials) and `/oauth2/jwks` against a local instance, at most 10 virtual users, record p50/p95/p99 and the environment.
