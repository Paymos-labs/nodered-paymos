# node-red-contrib-paymos

Official Node-RED contrib nodes for [Paymos](https://paymos.io) — a custodial crypto payment processor with unified double-entry merchant balances per asset. Create and manage invoices, inspect payout balances and server clock skew, and verify signed Paymos webhooks 100% offline directly inside your Node-RED flows.

Built with **zero runtime npm dependencies** (`"dependencies": {}`) on Node.js 20+ native `node:crypto` and `fetch`, targeting **Node-RED >= 3.0.0**.

## Highlights

- **4 Official Nodes:**
  - `paymos-config` — Encrypted Node-RED credential store locked to `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Live (`pk_live_*` / `rk_live_*`).
  - `paymos-invoice` — Create, get, list, cancel, and Sandbox-simulate invoices (`POST /v1/invoices`, `GET /v1/invoices/{id}`, `GET /v1/invoices`, `POST /v1/invoices/{id}/cancel`, `POST /v1/sandbox/invoices/{id}/simulate-payment`).
  - `paymos-balance` — Query merchant balances (`GET /v1/balances`, locally enforces Payout key `rk_*`) and check unauthenticated server time & clock skew (`GET /v1/time`).
  - `paymos-webhook` — 100% offline `X-Webhook-Signature` verifier with constant-time `crypto.timingSafeEqual`, primary + secondary rotation secret support, configurable replay tolerance, depth-/prototype-safe JSON parsing across all 18 canonical Paymos events, and dual outputs (`[verified event, RFC 9457 ProblemDetails]`).
- **5 Supported Assets (Strict Separation):**
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (up to 2 invoice decimal places).
  - **1 gold-backed asset:** `XAUT` (up to 6 invoice decimal places).
- **13 Mainnet Deposit Networks (11 Withdrawal Networks):**
  - `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON` (Polygon), `ARBITRUM` (Arbitrum), `OPTIMISM` (Optimism), `BASE` (Base), `TON` (TON), `AVAX` (Avalanche), `SOL` (Solana), `NEAR` (NEAR — deposit-only), `SUI` (Sui — deposit-only), `PLASMA` (Plasma).
- **45 ISO 4217 Fiat Pricing Currencies:**
  - Exact minor-unit precision enforced client-side before signing: 0 decimals (`JPY`, `KRW`, `VND`, `CLP`), 3 decimals (`BHD`, `KWD`), and 2 decimals (all other 39 supported currencies).
- **Transparent Paymos Pricing:**
  - **1.0%** standard incoming processing fee (reduced down to **0.3%** on request for high-volume merchants).
  - **0% Paymos withdrawal commission** (disclosed subsidised network fee only).
  - See [Paymos Pricing](https://paymos.io/pricing) for current details.
- **Hardened Security by Default:**
  - Single locked canonical API origin (`https://api.paymos.io`) — zero arbitrary base URL override.
  - Hosted checkout URLs (`https://checkout.paymos.io/invoice/{id}`) strictly validated on `https://*.paymos.io`.
  - `redirect: "manual"` with immediate zero-retry refusal on any `3xx` redirect.
  - 4 MiB hard streaming response body cap and bounded JSON nesting depth (`<= 32`).
  - RFC 9457 `ProblemDetails` errors with multi-layer secret redaction across verbatim, URL-encoded, and JSON/Unicode-escaped forms.

## Installation

### Node-RED Palette Manager

1. Open the Node-RED Editor menu (**Manage palette** → **Install**).
2. Search for `node-red-contrib-paymos` and click **Install**.

### CLI (inside your Node-RED user directory, typically `~/.node-red`)

```bash
npm install node-red-contrib-paymos
```

Restart Node-RED after installation. Four nodes appear under the **Paymos** palette category (plus the `paymos-config` configuration node).

## Quickstart

1. Open the [Paymos Dashboard](https://paymos.io/docs/overview) and copy your **Project ID** (`prj_...`) and a Sandbox **Payment API key pair** (`pk_test_...` and `sk_test_...`).
2. Drag a **paymos invoice** node onto your canvas, add a new **paymos-config** entry, select **Sandbox**, enter your Payment key & secret, and set **Default Project ID**.
3. Wire an **inject** node with the payload below into **paymos invoice** (`operation: create`) and attach a **debug** node:

```json
{
  "amount": "25.00",
  "currency": "USD",
  "external_order_id": "order-1001"
}
```

4. Deploy and trigger the flow. `msg.payload.payment_url` returns the hosted checkout URL (for example `https://checkout.paymos.io/invoice/{id}`), verified strictly on `https://*.paymos.io`.
5. Test payment completion in Sandbox using a second **paymos invoice** node with `operation: simulate` and `{ "invoice_id": "inv_...", "stage": "paid" }` (see the [Sandbox Testing Guide](https://paymos.io/docs/testing)).

## Node Reference

### 1. `paymos-config` (Configuration Node)

Stores all credentials inside Node-RED's encrypted credentials file (`flows_cred.json`) so keys are never exported inside `flows.json`:

| Field | Scope | Description |
| --- | --- | --- |
| **Environment** | Config | `sandbox` (`pk_test_*` / `rk_test_*`) or `live` (`pk_live_*` / `rk_live_*`). Cross-checked locally against key prefixes. |
| **API Origin** | Locked | Always `https://api.paymos.io` (read-only; custom overrides are rejected fail-closed). |
| **Payment Key & Secret** | Encrypted | `pk_test_*` / `pk_live_*` + secret for `paymos-invoice`. |
| **Payout Key & Secret** | Encrypted | Optional `rk_test_*` / `rk_live_*` + secret required only for `paymos-balance` (`balances`). |
| **Webhook Secret & Rotation Secret** | Encrypted | Primary `whsec_...` secret and optional secondary `whsec_...` secret for zero-downtime webhook secret rotation. |
| **Default Project ID / Currency / Timeout** | Config | Shared defaults for invoice nodes (`timeoutMs`: `1000..120000`, default `30000`). |

### 2. `paymos-invoice`

Executes signed Merchant API invoice operations with canonical `Authorization: HMAC-SHA256 <key>:<sig>` and `X-Request-Timestamp` headers:

| Operation | Endpoint | Key Requirement | Required `msg.payload` Fields |
| --- | --- | --- | --- |
| `create` | `POST /v1/invoices` | Payment (`pk_*`) | `amount`, `external_order_id`, plus `project_id` / `currency` (or config defaults). Optional `network` (crypto-priced only), `customer_fee_percent`, `client_id`, `products`. |
| `get` | `GET /v1/invoices/{id}` | Payment (`pk_*`) | `invoice_id` (or string `msg.payload` / node setting). |
| `list` | `GET /v1/invoices` | Payment (`pk_*`) | Optional `project_id`, `status` (string or array), `external_order_id`, `created_from`, `created_to`, `limit` (`1..100`), `cursor`. |
| `cancel` | `POST /v1/invoices/{id}/cancel` | Payment (`pk_*`) | `invoice_id`, `reason` (`1..500` chars). |
| `simulate` | `POST /v1/sandbox/invoices/{id}/simulate-payment` | **Sandbox Payment (`pk_test_*`) only** | `invoice_id`, `stage` (`paid`, `overpaid`, `underpay`, `cancel`, `paid_late`). Locally blocked for Live (`pk_live_*`) and Payout (`rk_*`) keys. |

### 3. `paymos-balance`

| Operation | Endpoint | Authentication | Output (`msg.payload`) |
| --- | --- | --- | --- |
| `balances` | `GET /v1/balances` | **Payout key (`rk_*`) enforced locally** | Array of unified double-entry asset balances (`[{ currency, available }, ...]`). Payment keys (`pk_*`) are rejected before any request leaves Node-RED. |
| `time` | `GET /v1/time` | **Unauthenticated** | `{ server_time, local_time, skew_seconds, abs_skew_seconds, within_signing_window, server_iso }`. Works with or without API keys. |

### 4. `paymos-webhook` (100% Offline Verifier)

Verifies Paymos `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) headers over the exact raw request bytes with zero outbound network calls:

- **Output 1 (Verified Event):** `msg.payload` is the validated Paymos event (`event_id`, `event_type`, `version`, `occurred_at`, `data`), `msg.topic` is `event_type`, `msg.statusCode` is `200`, and `msg.paymos` includes verification metadata (`matchedSecretSlot: "primary" | "secondary"`).
- **Output 2 (Invalid / Rejected):** `msg.payload` is a sanitized **RFC 9457 `ProblemDetails`** object (`type`, `title`, `status`, `detail`, `code`), `msg.statusCode` is set (`401` / `400` / `413` / `500`), and `msg.headers` sets `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. Wire Output 2 directly to an `http response` node.

#### Preserving Raw Webhook Bytes in Node-RED `http in`

Node-RED's default Express JSON body parser converts `application/json` requests into JavaScript objects before they reach `http in`. Because cryptographic HMAC verification MUST run over the exact raw wire bytes, `paymos-webhook` rejects pre-parsed objects fail-closed with HTTP `400` (`raw_body_required`).

Add a minimal `httpNodeMiddleware` snippet in your Node-RED `settings.js` to capture exact raw bytes on your webhook path:

```js
// Inside Node-RED settings.js
httpNodeMiddleware: function (req, res, next) {
  if (req.path === '/webhooks/paymos' && req.method === 'POST') {
    const MAX_BYTES = 1048576; // 1 MiB hard cap
    const chunks = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > MAX_BYTES) {
        aborted = true;
        res.status(413).type('application/problem+json; charset=utf-8').json({
          type: 'https://paymos.io/docs/errors/codes#payload_too_large',
          title: 'Payload Too Large',
          status: 413,
          detail: 'Webhook payload exceeds 1 MiB limit.',
          code: 'payload_too_large',
        });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      req.rawBody = Buffer.concat(chunks, total);
      next();
    });
    req.on('error', (err) => {
      if (!aborted) next(err);
    });
    return;
  }
  next();
}
```

Then wire:

`http in (POST /webhooks/paymos)` → `paymos-webhook`
- Output 1 → your order fulfillment / `switch` on `msg.topic` → `http response (200)`
- Output 2 → `http response` (automatically responds with RFC 9457 `ProblemDetails` and `401`/`400`)

#### All 18 Canonical Paymos Webhook Event Types

- **Invoice (9):** `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting`, `invoice.paid`, `invoice.paid_over`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled`, `invoice.paid_late`
- **Withdrawal (6):** `withdrawal.created`, `withdrawal.processing`, `withdrawal.completed`, `withdrawal.failed`, `withdrawal.cancelled`, `withdrawal.completion_rewound`
- **Payment Channel Deposit (3):** `payment_channel.deposit.confirming`, `payment_channel.deposit.reorged`, `payment_channel.deposit.confirmed`

## Documentation & Resources

- [Paymos Homepage](https://paymos.io)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)
- [Paymos Privacy Policy](https://paymos.io/privacy)

## Support & Security

- General support: [support@paymos.io](mailto:support@paymos.io)
- Security reports: [security@paymos.io](mailto:security@paymos.io) (see [SECURITY.md](SECURITY.md))
- Data handling: see [PRIVACY.md](PRIVACY.md)
- Repository: [github.com/Paymos-labs/nodered-paymos](https://github.com/Paymos-labs/nodered-paymos)

## License

MIT — see [LICENSE](LICENSE).
