# Privacy Policy — node-red-contrib-paymos

This privacy policy explains how the official **Paymos** Node-RED package (`node-red-contrib-paymos`) handles credentials and flow data inside your Node-RED runtime.

## 1. Data Processed by the Nodes

When you configure and execute `node-red-contrib-paymos`, the nodes process only the credentials and message properties you explicitly wire into your flow:

- **Encrypted Node-RED Credentials (`paymos-config`):** Paymos Payment API keys (`pk_live_*` / `pk_test_*`) and secrets, optional Payout API keys (`rk_live_*` / `rk_test_*`) and secrets, and webhook signing secrets (`whsec_*`). All credentials are stored exclusively in Node-RED's encrypted credentials file (`flows_cred.json`) and are excluded from exported `flows.json`.
- **Invoice & Balance Operations (`paymos-invoice`, `paymos-balance`):** Fields you supply in `msg.payload` or node settings (`project_id`, `amount`, `currency`, `external_order_id`, optional `network`, `customer_fee_percent`, `client_id`, `products`, `invoice_id`, `reason`, `stage`, and list query filters).
- **Offline Webhook Verification (`paymos-webhook`):** Incoming raw request body bytes and `X-Webhook-Signature` header verified completely locally without outbound network traffic.

## 2. Data Transmission and Third Parties

- Outbound requests from `paymos-invoice` and `paymos-balance` connect exclusively over HTTPS to the canonical Paymos Merchant API origin (`https://api.paymos.io`).
- `paymos-webhook` executes 100% offline and transmits no data to Paymos or any third party.
- This package sends **no** telemetry, analytics, crash reports, or third-party tracking requests.
- HTTP redirects are disabled (`redirect: "manual"`) so signed `Authorization` headers are never forwarded off-origin or downgraded to plaintext HTTP.

## 3. Data Storage and Retention

- `node-red-contrib-paymos` does not create external databases or write merchant credentials or payment payloads to disk outside Node-RED's built-in flow/credential storage.
- Error outputs and Node-RED status text redact API keys, API secrets, HMAC signatures, and webhook secrets before emitting RFC 9457 `ProblemDetails`.
- Invoice, balance, and settlement records processed by the Paymos API are governed by the [Paymos Privacy Policy](https://paymos.io/privacy) and [Paymos Terms of Service](https://paymos.io/terms).

## 4. Contact

- Support: support@paymos.io
- Security: security@paymos.io
- Website: https://paymos.io
- Privacy Policy: https://paymos.io/privacy
