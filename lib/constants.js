'use strict';

const PAYMOS_API_ORIGIN = 'https://api.paymos.io';
const PAYMOS_CHECKOUT_ORIGIN = 'https://checkout.paymos.io';
const PAYMOS_USER_AGENT = 'paymos-nodered/1.0.0';
const PAYMOS_REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
const PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';
const PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';
const PAYMOS_PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';

const PAYMOS_DEFAULT_TIMEOUT_MS = 30000;
const PAYMOS_MIN_TIMEOUT_MS = 1000;
const PAYMOS_MAX_TIMEOUT_MS = 120000;

const PAYMOS_DEFAULT_MAX_RETRIES = 2;
const PAYMOS_MAX_RETRIES_LIMIT = 10;
const PAYMOS_DEFAULT_BASE_DELAY_MS = 150;
const PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS = 30000;
const PAYMOS_MAX_TIMER_DELAY_MS = 2147483647;

const PAYMOS_MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap
const PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES = 1 * 1024 * 1024; // 1 MiB
const PAYMOS_MAX_WEBHOOK_PAYLOAD_BYTES = 4 * 1024 * 1024; // 4 MiB upper bound
const PAYMOS_MIN_WEBHOOK_PAYLOAD_BYTES = 1024; // 1 KiB lower bound
const PAYMOS_MAX_JSON_DEPTH = 32;

const PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS = 1;
const PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;

/** The 4 accepted stablecoins on Paymos (2 invoice decimal places). */
const PAYMOS_STABLECOINS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI']);

/** The 1 accepted gold-backed asset on Paymos (6 invoice decimal places; separate from stablecoins). */
const PAYMOS_GOLD_ASSETS = Object.freeze(['XAUT']);

/** All 5 accepted crypto assets on Paymos (4 stablecoins + 1 gold-backed asset XAUT). */
const PAYMOS_ACCEPTED_ASSETS = Object.freeze([...PAYMOS_STABLECOINS, ...PAYMOS_GOLD_ASSETS]);

/** Maximum decimal places for crypto-priced invoices by asset. */
const PAYMOS_CRYPTO_DECIMALS = Object.freeze(
  Object.assign(Object.create(null), {
    USDT: 2,
    USDC: 2,
    USD1: 2,
    DAI: 2,
    XAUT: 6,
  }),
);

/** All 13 canonical mainnet deposit networks on Paymos. */
const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'SUI',
  'PLASMA',
]);

/** All 11 canonical mainnet withdrawal networks on Paymos (NEAR and SUI are deposit-only). */
const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
]);

/**
 * All 45 canonical ISO 4217 fiat currencies supported by Paymos, mapped to exact minor units:
 * - 0 decimals (4): JPY, KRW, VND, CLP
 * - 3 decimals (2): BHD, KWD
 * - 2 decimals (39): all other supported currencies
 */
const PAYMOS_FIAT_MINOR_UNITS = Object.freeze(
  Object.assign(Object.create(null), {
    // 0-decimal currencies (4)
    JPY: 0,
    KRW: 0,
    VND: 0,
    CLP: 0,
    // 3-decimal currencies (2)
    BHD: 3,
    KWD: 3,
    // 2-decimal currencies (39)
    USD: 2,
    EUR: 2,
    GBP: 2,
    CHF: 2,
    CAD: 2,
    AUD: 2,
    NZD: 2,
    PLN: 2,
    CZK: 2,
    DKK: 2,
    SEK: 2,
    NOK: 2,
    HUF: 2,
    RUB: 2,
    UAH: 2,
    GEL: 2,
    CNY: 2,
    HKD: 2,
    INR: 2,
    IDR: 2,
    MYR: 2,
    PHP: 2,
    THB: 2,
    PKR: 2,
    SGD: 2,
    BRL: 2,
    MXN: 2,
    ARS: 2,
    TRY: 2,
    AED: 2,
    ILS: 2,
    NGN: 2,
    ZAR: 2,
    BDT: 2,
    BMD: 2,
    LKR: 2,
    MMK: 2,
    SAR: 2,
    TWD: 2,
  }),
);

const PAYMOS_FIAT_CURRENCIES = Object.freeze(Object.keys(PAYMOS_FIAT_MINOR_UNITS));

/** All 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel). */
const PAYMOS_WEBHOOK_EVENT_TYPES = Object.freeze([
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
]);

const PAYMOS_INVOICE_STATUSES = Object.freeze([
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

const PAYMOS_SIMULATE_INVOICE_STAGES = Object.freeze([
  'paid',
  'overpaid',
  'underpay',
  'cancel',
  'paid_late',
]);

const PAYMOS_ENVIRONMENTS = Object.freeze(['sandbox', 'live']);

const PAYMOS_INVOICE_OPERATIONS = Object.freeze(['create', 'get', 'list', 'cancel', 'simulate']);
const PAYMOS_BALANCE_OPERATIONS = Object.freeze(['balances', 'time']);

const PAYMOS_HTTP_ERROR_CODES = Object.freeze(
  Object.assign(Object.create(null), {
    400: 'validation',
    401: 'authentication',
    403: 'permission',
    404: 'not_found',
    409: 'conflict',
    410: 'gone',
    429: 'rate_limit',
    500: 'server',
    503: 'unavailable',
  }),
);

module.exports = {
  PAYMOS_API_ORIGIN,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_USER_AGENT,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PAYMOS_PROBLEM_TYPE_BASE,
  PAYMOS_PROBLEM_CONTENT_TYPE,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PAYMOS_MIN_TIMEOUT_MS,
  PAYMOS_MAX_TIMEOUT_MS,
  PAYMOS_DEFAULT_MAX_RETRIES,
  PAYMOS_MAX_RETRIES_LIMIT,
  PAYMOS_DEFAULT_BASE_DELAY_MS,
  PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS,
  PAYMOS_MAX_TIMER_DELAY_MS,
  PAYMOS_MAX_RESPONSE_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_MAX_WEBHOOK_PAYLOAD_BYTES,
  PAYMOS_MIN_WEBHOOK_PAYLOAD_BYTES,
  PAYMOS_MAX_JSON_DEPTH,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_STABLECOINS,
  PAYMOS_GOLD_ASSETS,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_CRYPTO_DECIMALS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_ENVIRONMENTS,
  PAYMOS_INVOICE_OPERATIONS,
  PAYMOS_BALANCE_OPERATIONS,
  PAYMOS_HTTP_ERROR_CODES,
};
