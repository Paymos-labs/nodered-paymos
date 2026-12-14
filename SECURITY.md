# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `node-red-contrib-paymos`, please report it privately to **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A description of the vulnerability and affected files/nodes
- Minimal reproduction steps or sanitized flow JSON (with all keys removed)
- Node.js and Node-RED versions

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Security Architecture & Safeguards

1. **Zero Runtime Dependencies (`"dependencies": {}`):**
   - Uses only Node.js built-in `node:crypto` and native `fetch` on Node.js >= 20, eliminating third-party supply-chain dependency risk.

2. **Encrypted Credentials & Strict Key Separation:**
   - All API keys, API secrets, and webhook signing secrets are registered via Node-RED's encrypted `credentials` store and never exported in `flows.json`.
   - `paymos-invoice` enforces Payment API keys (`pk_test_*` / `pk_live_*`) and rejects Payout keys (`rk_*`) locally.
   - `paymos-invoice` (`simulate`) enforces `environment === "sandbox"` and `pk_test_*` locally before any network request.
   - `paymos-balance` (`balances`) enforces Payout API keys (`rk_test_*` / `rk_live_*`) and rejects Payment keys (`pk_*`) locally.
   - Key prefixes are cross-checked against the selected environment (`sandbox` vs `live`).

3. **SSRF, Redirect & Response-Size Defense:**
   - API origin is strictly locked to `https://api.paymos.io` (zero arbitrary `baseUrl` override).
   - Every HTTP request uses `redirect: "manual"` with immediate zero-retry refusal on any `3xx` status code.
   - Streaming response bodies are hard-capped at 4 MiB (`4,194,304` bytes).
   - Returned `payment_url` fields are strictly verified on `https://*.paymos.io` without credentials, custom ports, or embedded secrets.

4. **Offline Constant-Time Webhook Verification & Prototype Safety:**
   - `paymos-webhook` operates 100% offline using `crypto.timingSafeEqual` over 32-byte HMAC-SHA256 digests across primary and optional secondary rotation secrets.
   - Enforces exact raw UTF-8/Buffer body preservation and rejects pre-parsed JavaScript objects fail-closed.
   - Fails closed on non-positive or `NaN` replay tolerance values (default `300` seconds).
   - Parses JSON with strict UTF-8 decoding, bounded nesting depth (`<= 32`), and rejection of `__proto__`, `constructor`, and `prototype` keys across all 18 canonical Paymos event types.

5. **RFC 9457 ProblemDetails & Secret Redaction:**
   - All error outputs conform to RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
   - Raw native `Error` messages are never echoed directly, and secrets are redacted across verbatim, URL-encoded, JSON-escaped, and Unicode/hex-escaped forms.
