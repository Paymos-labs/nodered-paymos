'use strict';

const {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_ORIGIN,
  PAYMOS_CRYPTO_DECIMALS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_ENVIRONMENTS,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_MAX_JSON_DEPTH,
  PAYMOS_WITHDRAWAL_NETWORKS,
} = require('./constants');
const { PaymosConfigurationError, PaymosError } = require('./errors');

const ACCEPTED_ASSET_SET = new Set(PAYMOS_ACCEPTED_ASSETS);
const DEPOSIT_NETWORK_SET = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const ENVIRONMENT_SET = new Set(PAYMOS_ENVIRONMENTS);

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const DOT_SEGMENT_RE = /(?:^|\/)\.\.?(?:\/|$)/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const STRICT_DECIMAL_RE = /^(?:0|[1-9]\d{0,11})(?:\.(\d+))?$/;
const SECRET_URL_PATTERNS = [
  'sk_live_',
  'sk_test_',
  'whsec_',
  'rk_live_',
  'rk_test_',
  'rs_live_',
  'rs_test_',
];
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Enforces the single canonical Paymos API origin (`https://api.paymos.io`).
 * Zero arbitrary SSRF baseUrl override is allowed.
 */
function assertCanonicalApiOrigin(value) {
  if (value === undefined || value === null || value === '') {
    return PAYMOS_API_ORIGIN;
  }
  if (typeof value !== 'string') {
    throw new PaymosConfigurationError(
      'API origin is locked to https://api.paymos.io and cannot be overridden.',
      { code: 'invalid_api_origin', field: 'baseUrl' },
    );
  }
  const normalized = value.endsWith('/') ? value.slice(0, -1) : value;
  if (normalized !== PAYMOS_API_ORIGIN) {
    throw new PaymosConfigurationError(
      'Custom API base URLs are not allowed. Paymos Live and Sandbox requests always use https://api.paymos.io.',
      { code: 'invalid_api_origin', field: 'baseUrl' },
    );
  }
  return PAYMOS_API_ORIGIN;
}

/**
 * Validates that a hosted checkout `payment_url` strictly uses `https://` on
 * `*.paymos.io` (e.g. `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`)
 * with no embedded credentials, no custom ports, no IP literals, no control chars,
 * and no embedded secret keys.
 */
function isAllowedPaymentUrl(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
    return false;
  }
  if (value !== value.trim()) {
    return false;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x20 ||
      code >= 0x7f ||
      code === 0x5c || // \
      code === 0x3c || // <
      code === 0x3e || // >
      code === 0x22 || // "
      code === 0x27 || // '
      code === 0x60 // `
    ) {
      return false;
    }
  }
  if (!value.startsWith('https://')) {
    return false;
  }

  const afterScheme = value.slice('https://'.length);
  const sepIndex = afterScheme.search(/[/?#]/);
  const rawAuthority = sepIndex === -1 ? afterScheme : afterScheme.slice(0, sepIndex);
  if (
    rawAuthority === '' ||
    rawAuthority.includes('@') ||
    rawAuthority.includes(':') ||
    rawAuthority.includes('[') ||
    rawAuthority.includes(']')
  ) {
    return false;
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '' || parsed.port !== '') {
    return false;
  }

  const host = parsed.hostname.toLowerCase();
  if (host.length > 253 || host.startsWith('.') || host.endsWith('.') || host.includes('..')) {
    return false;
  }
  // Strictly require a *.paymos.io subdomain (e.g. checkout.paymos.io or pay.paymos.io).
  if (!host.endsWith('.paymos.io') || host.length <= '.paymos.io'.length) {
    return false;
  }

  const labels = host.split('.');
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }

  const rawPathAndRest = sepIndex === -1 ? '' : afterScheme.slice(sepIndex);
  const rawPathOnly = rawPathAndRest.split(/[?#]/, 1)[0];
  if (
    DOT_SEGMENT_RE.test(rawPathOnly) ||
    ENCODED_TRAVERSAL_RE.test(rawPathOnly) ||
    DOT_SEGMENT_RE.test(parsed.pathname) ||
    ENCODED_TRAVERSAL_RE.test(parsed.pathname)
  ) {
    return false;
  }

  // Bounded percent-decoding check against smuggled secrets or control chars.
  let cur = value;
  for (let pass = 0; pass < 5; pass += 1) {
    if (/%[01][0-9a-f]|%7f/i.test(cur) || CONTROL_CHAR_RE.test(cur)) {
      return false;
    }
    const lower = cur.toLowerCase();
    for (const pat of SECRET_URL_PATTERNS) {
      if (lower.includes(pat)) {
        return false;
      }
    }
    let next;
    try {
      next = cur.replace(/%([0-9a-f]{2})/gi, (_, hex) =>
        String.fromCharCode(Number.parseInt(hex, 16)),
      );
    } catch {
      return false;
    }
    if (next === cur) {
      break;
    }
    cur = next;
  }

  return true;
}

function assertValidPaymentUrl(value, secrets = []) {
  if (!isAllowedPaymentUrl(value)) {
    throw new PaymosError(
      'API response contained a payment_url outside the allowed https://*.paymos.io origin.',
      { status: 502, code: 'invalid_payment_url', title: 'Invalid Payment URL', secrets },
    );
  }
  return value;
}

/**
 * Classifies a Paymos API key prefix:
 * - pk_live_* -> { kind: 'payment', environment: 'live' }
 * - pk_test_* -> { kind: 'payment', environment: 'sandbox' }
 * - rk_live_* -> { kind: 'payout', environment: 'live' }
 * - rk_test_* -> { kind: 'payout', environment: 'sandbox' }
 */
function classifyApiKey(apiKey) {
  if (typeof apiKey !== 'string' || apiKey.length === 0 || INVALID_API_KEY_RE.test(apiKey)) {
    return null;
  }
  if (/^pk_live_[A-Za-z0-9_-]{3,128}$/.test(apiKey)) {
    return { kind: 'payment', environment: 'live' };
  }
  if (/^pk_test_[A-Za-z0-9_-]{3,128}$/.test(apiKey)) {
    return { kind: 'payment', environment: 'sandbox' };
  }
  if (/^rk_live_[A-Za-z0-9_-]{3,128}$/.test(apiKey)) {
    return { kind: 'payout', environment: 'live' };
  }
  if (/^rk_test_[A-Za-z0-9_-]{3,128}$/.test(apiKey)) {
    return { kind: 'payout', environment: 'sandbox' };
  }
  return null;
}

function validateEnvironment(env) {
  if (typeof env !== 'string' || !ENVIRONMENT_SET.has(env)) {
    throw new PaymosConfigurationError('Environment must be either "sandbox" or "live".', {
      code: 'invalid_environment',
      field: 'environment',
    });
  }
  return env;
}

function assertPaymentCredentials(apiKey, apiSecret, environment, secrets = []) {
  const env = validateEnvironment(environment);
  const classified = classifyApiKey(apiKey);
  if (!classified) {
    throw new PaymosConfigurationError(
      'Payment API key must be a valid Paymos key matching pk_live_* or pk_test_*.',
      { code: 'invalid_api_key', field: 'apiKey', secrets },
    );
  }
  if (classified.kind !== 'payment') {
    throw new PaymosConfigurationError(
      'Invoice operations require a Payment API key (pk_live_* or pk_test_*). Payout keys (rk_*) are not permitted here.',
      { status: 403, code: 'payment_key_required', field: 'apiKey', secrets },
    );
  }
  if (classified.environment !== env) {
    throw new PaymosConfigurationError(
      `Payment API key environment (${classified.environment}) does not match configured environment (${env}).`,
      { status: 403, code: 'environment_mismatch', field: 'apiKey', secrets },
    );
  }
  if (typeof apiSecret !== 'string' || apiSecret.trim() === '' || CONTROL_CHAR_RE.test(apiSecret)) {
    throw new PaymosConfigurationError(
      'Payment API secret is required and must not contain control characters.',
      { code: 'missing_api_secret', field: 'apiSecret', secrets },
    );
  }
  return { apiKey, apiSecret, environment: env };
}

function assertPayoutCredentials(payoutApiKey, payoutApiSecret, environment, secrets = []) {
  const env = validateEnvironment(environment);
  const classified = classifyApiKey(payoutApiKey);
  if (!classified) {
    throw new PaymosConfigurationError(
      'Balance operations require a Payout API key matching rk_live_* or rk_test_*.',
      { status: 403, code: 'payout_key_required', field: 'payoutApiKey', secrets },
    );
  }
  if (classified.kind !== 'payout') {
    throw new PaymosConfigurationError(
      'Balance operations require a Payout API key (rk_live_* or rk_test_*). Payment keys (pk_*) are rejected locally.',
      { status: 403, code: 'payout_key_required', field: 'payoutApiKey', secrets },
    );
  }
  if (classified.environment !== env) {
    throw new PaymosConfigurationError(
      `Payout API key environment (${classified.environment}) does not match configured environment (${env}).`,
      { status: 403, code: 'environment_mismatch', field: 'payoutApiKey', secrets },
    );
  }
  if (
    typeof payoutApiSecret !== 'string' ||
    payoutApiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(payoutApiSecret)
  ) {
    throw new PaymosConfigurationError(
      'Payout API secret is required and must not contain control characters.',
      { code: 'missing_payout_secret', field: 'payoutApiSecret', secrets },
    );
  }
  return { apiKey: payoutApiKey, apiSecret: payoutApiSecret, environment: env };
}

function assertSandboxPaymentKey(apiKey, environment, secrets = []) {
  const env = validateEnvironment(environment);
  const classified = classifyApiKey(apiKey);
  if (env !== 'sandbox' || !classified || classified.kind !== 'payment' || classified.environment !== 'sandbox') {
    throw new PaymosConfigurationError(
      'Invoice payment simulation is strictly Sandbox-only and requires environment="sandbox" with a pk_test_* Payment API key.',
      { status: 403, code: 'sandbox_only_operation', field: 'operation', secrets },
    );
  }
}

function isFiatCurrency(currency) {
  return typeof currency === 'string' && PAYMOS_FIAT_MINOR_UNITS[currency] !== undefined;
}

function isAcceptedCryptoAsset(currency) {
  return typeof currency === 'string' && ACCEPTED_ASSET_SET.has(currency);
}

/**
 * Returns max allowed decimal places for a canonical Paymos currency (fiat ISO 4217 or crypto).
 * Returns null if currency is not supported.
 */
function getCurrencyMaxDecimals(currency) {
  if (typeof currency !== 'string') {
    return null;
  }
  if (PAYMOS_FIAT_MINOR_UNITS[currency] !== undefined) {
    return PAYMOS_FIAT_MINOR_UNITS[currency];
  }
  if (PAYMOS_CRYPTO_DECIMALS[currency] !== undefined) {
    return PAYMOS_CRYPTO_DECIMALS[currency];
  }
  return null;
}

function validateCurrency(value) {
  if (typeof value !== 'string' || value.trim() === '' || CONTROL_CHAR_RE.test(value)) {
    throw new PaymosConfigurationError('currency must be a non-empty currency code.', {
      code: 'invalid_currency',
      field: 'currency',
    });
  }
  const normalized = value.trim().toUpperCase();
  if (getCurrencyMaxDecimals(normalized) === null) {
    throw new PaymosConfigurationError(
      `Unsupported currency "${normalized}". Expected one of the 45 supported ISO 4217 fiat currencies or 5 crypto assets (USDT, USDC, USD1, DAI, XAUT).`,
      { code: 'invalid_currency', field: 'currency' },
    );
  }
  return normalized;
}

/**
 * Validates a decimal amount string against exact ISO 4217 fiat minor units
 * (0 dec: JPY/KRW/VND/CLP; 3 dec: BHD/KWD; 2 dec: all other 39) or crypto decimals
 * (<=2 for stablecoins USDT/USDC/USD1/DAI; <=6 for gold-backed XAUT).
 */
function validateAmountForCurrency(value, currency, { allowZero = false, fieldName = 'amount' } = {}) {
  const normalizedCurrency = validateCurrency(currency);
  const maxDecimals = getCurrencyMaxDecimals(normalizedCurrency);

  const raw = typeof value === 'number' && Number.isFinite(value) ? String(value) : value;
  if (typeof raw !== 'string' || raw.trim() === '' || raw !== raw.trim()) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a canonical decimal string without leading or trailing spaces.`,
      { code: 'invalid_amount', field: fieldName },
    );
  }

  const match = STRICT_DECIMAL_RE.exec(raw);
  if (!match) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a positive canonical decimal string (no signs, leading zeros, or scientific notation).`,
      { code: 'invalid_amount', field: fieldName },
    );
  }

  const fracPart = match[1];
  if (fracPart !== undefined) {
    if (maxDecimals === 0) {
      throw new PaymosConfigurationError(
        `${fieldName} for zero-decimal currency ${normalizedCurrency} must not contain fractional digits.`,
        { code: 'invalid_amount_precision', field: fieldName },
      );
    }
    if (fracPart.length > maxDecimals) {
      throw new PaymosConfigurationError(
        `${fieldName} for ${normalizedCurrency} allows at most ${maxDecimals} decimal places.`,
        { code: 'invalid_amount_precision', field: fieldName },
      );
    }
  }

  if (!allowZero && !/[1-9]/.test(raw)) {
    throw new PaymosConfigurationError(`${fieldName} must be strictly greater than zero.`, {
      code: 'invalid_amount',
      field: fieldName,
    });
  }

  return raw;
}

function validateDepositNetwork(network) {
  if (typeof network !== 'string' || network.trim() === '' || CONTROL_CHAR_RE.test(network)) {
    throw new PaymosConfigurationError('network must be a non-empty canonical Paymos deposit network code.', {
      code: 'invalid_network',
      field: 'network',
    });
  }
  const normalized = network.trim().toUpperCase();
  if (normalized === 'TRON') {
    throw new PaymosConfigurationError(
      'Use canonical Paymos network code "TRC20" instead of "TRON".',
      { code: 'invalid_network', field: 'network' },
    );
  }
  if (!DEPOSIT_NETWORK_SET.has(normalized)) {
    throw new PaymosConfigurationError(
      `Unsupported deposit network "${normalized}". Supported deposit networks: ${PAYMOS_DEPOSIT_NETWORKS.join(', ')}.`,
      { code: 'invalid_network', field: 'network' },
    );
  }
  return normalized;
}

function validatePath(path) {
  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    path.startsWith('//') ||
    DOT_SEGMENT_RE.test(path) ||
    /[?#\\\u0000-\u001f\u007f\s]/.test(path) ||
    ENCODED_TRAVERSAL_RE.test(path)
  ) {
    throw new PaymosConfigurationError(
      'Request path must start with a single "/" and cannot contain traversal segments, whitespace, control characters, "?", or "#".',
      { code: 'invalid_path', field: 'path' },
    );
  }

  let decoded;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    throw new PaymosConfigurationError('Request path contains malformed percent-encoding.', {
      code: 'invalid_path',
      field: 'path',
    });
  }
  if (DOT_SEGMENT_RE.test(decoded) || /[\\?#\u0000-\u001f\u007f]/.test(decoded)) {
    throw new PaymosConfigurationError('Request path contains disallowed decoded characters or traversal.', {
      code: 'invalid_path',
      field: 'path',
    });
  }
  return path;
}

function validateIdentifier(value, fieldName) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new PaymosConfigurationError(`${fieldName} is required and must be a non-empty string.`, {
      code: 'invalid_parameter',
      field: fieldName,
    });
  }
  const trimmed = value.trim();
  if (
    CONTROL_CHAR_RE.test(trimmed) ||
    /[\s/\\?#]/.test(trimmed) ||
    trimmed === '.' ||
    trimmed === '..' ||
    ENCODED_TRAVERSAL_RE.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} contains disallowed path or control characters.`,
      { code: 'invalid_parameter', field: fieldName },
    );
  }
  return trimmed;
}

/**
 * Iterative O(N) JSON nesting depth check that runs BEFORE JSON.parse so deeply nested
 * payloads (e.g. 5000 nested brackets) fail closed without exhausting V8's call stack.
 */
function assertJsonDepthWithinLimit(jsonText, maxDepth = PAYMOS_MAX_JSON_DEPTH) {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const ch = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 0x5c) {
        // backslash
        escaped = true;
      } else if (ch === 0x22) {
        // quote
        inString = false;
      }
      continue;
    }

    if (ch === 0x22) {
      inString = true;
    } else if (ch === 0x7b || ch === 0x5b) {
      // '{' or '['
      depth += 1;
      if (depth > maxDepth) {
        return false;
      }
    } else if (ch === 0x7d || ch === 0x5d) {
      // '}' or ']'
      if (depth > 0) {
        depth -= 1;
      }
    }
  }
  return true;
}

/**
 * Iterative tree inspection to guarantee zero prototype-pollution keys (`__proto__`,
 * `constructor`, `prototype`) exist anywhere in a parsed JSON value.
 */
function containsForbiddenPrototypeKey(root) {
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== 'object') {
      continue;
    }
    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i += 1) {
        const item = current[i];
        if (item !== null && typeof item === 'object') {
          stack.push(item);
        }
      }
      continue;
    }
    const keys = Object.keys(current);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        return true;
      }
      const val = current[key];
      if (val !== null && typeof val === 'object') {
        stack.push(val);
      }
    }
  }
  return false;
}

/**
 * Bounded, strict UTF-8, depth-safe, prototype-safe JSON parser.
 */
function safeJsonParse(
  input,
  { maxBytes, maxDepth = PAYMOS_MAX_JSON_DEPTH, rejectPrototypeKeys = true } = {},
) {
  let text;
  if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    if (maxBytes !== undefined && input.byteLength > maxBytes) {
      return { ok: false, reason: 'payload_too_large' };
    }
    try {
      text = STRICT_UTF8_DECODER.decode(input);
    } catch {
      return { ok: false, reason: 'invalid_utf8' };
    }
  } else if (typeof input === 'string') {
    if (maxBytes !== undefined && Buffer.byteLength(input, 'utf8') > maxBytes) {
      return { ok: false, reason: 'payload_too_large' };
    }
    text = input;
  } else {
    return { ok: false, reason: 'invalid_input' };
  }

  const normalizedText = text.startsWith('\uFEFF') ? text.slice(1) : text;
  if (!assertJsonDepthWithinLimit(normalizedText, maxDepth)) {
    return { ok: false, reason: 'max_depth_exceeded' };
  }

  let parsed;
  try {
    parsed = JSON.parse(normalizedText);
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }

  if (rejectPrototypeKeys && containsForbiddenPrototypeKey(parsed)) {
    return { ok: false, reason: 'prototype_pollution_blocked' };
  }

  return { ok: true, value: parsed };
}

module.exports = {
  FORBIDDEN_PROTO_KEYS,
  WITHDRAWAL_NETWORK_SET,
  assertCanonicalApiOrigin,
  isAllowedPaymentUrl,
  assertValidPaymentUrl,
  classifyApiKey,
  validateEnvironment,
  assertPaymentCredentials,
  assertPayoutCredentials,
  assertSandboxPaymentKey,
  isFiatCurrency,
  isAcceptedCryptoAsset,
  getCurrencyMaxDecimals,
  validateCurrency,
  validateAmountForCurrency,
  validateDepositNetwork,
  validatePath,
  validateIdentifier,
  assertJsonDepthWithinLimit,
  containsForbiddenPrototypeKey,
  safeJsonParse,
};
