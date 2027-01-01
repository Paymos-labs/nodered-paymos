# Changelog

All notable changes to `node-red-contrib-paymos` are documented in this file.

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-14

### Added

- `paymos-config` Node-RED configuration node using encrypted Node-RED credentials (`apiKey`, `apiSecret`, `payoutApiKey`, `payoutApiSecret`, `webhookSecret`, `webhookSecretSecondary`), locked strictly to `https://api.paymos.io` for both Sandbox and Live.
- `paymos-invoice` node supporting `create`, `get`, `list`, `cancel`, and Sandbox-only `simulate` operations with exact 45 ISO 4217 fiat minor-unit validation, crypto decimal precision validation (`USDT`/`USDC`/`USD1`/`DAI` <= 2 decimals, gold-backed `XAUT` <= 6 decimals), canonical HMAC-SHA256 request signing, `https://*.paymos.io` `payment_url` validation, redirect refusal (`redirect: "manual"`), 4 MiB streaming response cap, and redacted RFC 9457 `ProblemDetails` errors.
- `paymos-balance` node supporting `balances` (`GET /v1/balances`, locally enforcing Payout key `rk_*`) and unauthenticated `time` (`GET /v1/time` with server clock skew calculation).
- `paymos-webhook` 100% offline webhook verifier supporting `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`), primary + secondary secret rotation, constant-time `crypto.timingSafeEqual`, fail-closed replay tolerance validation (default 300s), raw UTF-8/Buffer body enforcement, bounded depth-safe and prototype-safe JSON parsing across all 18 canonical Paymos event types, and dual outputs (`[verified event, RFC 9457 ProblemDetails]`).
- Zero runtime npm dependencies (`"dependencies": {}`), targeting Node.js >= 20 and Node-RED >= 3.0.0.
