'use strict';

const { createHmac, timingSafeEqual } = require('node:crypto');
const {
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_JSON_DEPTH,
  PAYMOS_MAX_WEBHOOK_PAYLOAD_BYTES,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_PAYLOAD_BYTES,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} = require('./constants');
const { PaymosWebhookPayloadError, PaymosWebhookSignatureError } = require('./errors');
const { safeJsonParse } = require('./validation');

const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const MAX_SIGNATURE_HEADER_BYTES = 4096;
const MAX_SIGNATURE_CANDIDATES = 10;

// Null-prototype table + Set so Object.prototype keys can never match.
const CANONICAL_EVENT_TYPE_TABLE = Object.create(null);
const CANONICAL_EVENT_TYPE_SET = new Set();
for (const eventType of PAYMOS_WEBHOOK_EVENT_TYPES) {
  CANONICAL_EVENT_TYPE_TABLE[eventType] = true;
  CANONICAL_EVENT_TYPE_SET.add(eventType);
}

const PROTOTYPE_PROPERTY_NAMES = new Set([
  '__proto__',
  'constructor',
  'prototype',
  ...Object.getOwnPropertyNames(Object.prototype),
]);

/**
 * Returns true if value is one of the 18 canonical Paymos webhook event types.
 */
function isPaymosWebhookEventType(value) {
  if (typeof value !== 'string') {
    return false;
  }
  return CANONICAL_EVENT_TYPE_TABLE[value] === true && CANONICAL_EVENT_TYPE_SET.has(value);
}

/**
 * Normalizes a single secret or `[primary, secondary]` secret array for rotation support.
 */
function normalizeWebhookSecrets(secretOrSecrets) {
  const candidates = Array.isArray(secretOrSecrets) ? secretOrSecrets : [secretOrSecrets];
  const valid = [];
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      if (CONTROL_CHAR_RE.test(candidate)) {
        throw new PaymosWebhookSignatureError(
          'invalid_options',
          'Webhook signing secret must not contain control characters.',
          { secrets: valid.concat([candidate]) },
        );
      }
      valid.push(candidate);
    }
  }
  if (valid.length === 0) {
    throw new PaymosWebhookSignatureError(
      'missing_secret',
      'Webhook signing secret is not configured.',
    );
  }
  return valid;
}

/**
 * Validates replay tolerance strictly (positive safe integer in [1, 86400];
 * fails closed on 0, negative values, NaN, Infinity, floats, or invalid types).
 */
function normalizeToleranceSeconds(toleranceSeconds, secrets = []) {
  const value =
    toleranceSeconds === undefined ? PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS : toleranceSeconds;
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS ||
    value > PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook replay tolerance must be a positive integer between ${PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS} and ${PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
      { secrets },
    );
  }
  return value;
}

function normalizeMaxPayloadBytes(maxPayloadBytes, secrets = []) {
  const value =
    maxPayloadBytes === undefined ? PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES : maxPayloadBytes;
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < PAYMOS_MIN_WEBHOOK_PAYLOAD_BYTES ||
    value > PAYMOS_MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook maxPayloadBytes must be an integer between ${PAYMOS_MIN_WEBHOOK_PAYLOAD_BYTES} and ${PAYMOS_MAX_WEBHOOK_PAYLOAD_BYTES}.`,
      { secrets },
    );
  }
  return value;
}

function toRawBuffer(rawBody) {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8');
  }
  return null;
}

/**
 * Extracts strictly the canonical `X-Webhook-Signature` header (case-insensitive)
 * from a Node/Express/Node-RED headers object. Never accepts non-canonical aliases.
 */
function extractWebhookSignatureHeader(headers) {
  if (!headers || typeof headers !== 'object') {
    return undefined;
  }
  const target = PAYMOS_WEBHOOK_SIGNATURE_HEADER.toLowerCase();
  const keys = Object.keys(headers);
  let found;
  let matchCount = 0;
  for (let i = 0; i < keys.length; i += 1) {
    if (keys[i].toLowerCase() === target) {
      matchCount += 1;
      found = headers[keys[i]];
    }
  }
  if (matchCount !== 1) {
    return undefined;
  }
  return found;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
 * Returns null on missing, array, oversized, malformed, duplicate `t=`, non-integer `t`,
 * uppercase/non-64-hex `v1`, or excessive signature count.
 */
function parseWebhookSignatureHeader(header) {
  if (typeof header !== 'string' || header.trim() === '') {
    return null;
  }
  if (Buffer.byteLength(header, 'utf8') > MAX_SIGNATURE_HEADER_BYTES) {
    return null;
  }

  let timestamp;
  let timestampCount = 0;
  const signatures = [];

  for (const rawPart of header.split(',')) {
    const part = rawPart.trim();
    if (part === '') {
      return null;
    }

    const eqIndex = part.indexOf('=');
    if (eqIndex < 1) {
      return null;
    }

    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (key === '' || value === '') {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1) {
        return null;
      }
      if (!CANONICAL_NON_NEGATIVE_INT_RE.test(value)) {
        return null;
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return null;
      }
      timestamp = parsed;
    } else if (key === 'v1') {
      if (!LOWER_HEX_64_RE.test(value)) {
        return null;
      }
      signatures.push(value);
      if (signatures.length > MAX_SIGNATURE_CANDIDATES) {
        return null;
      }
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header over the exact raw UTF-8/Buffer body bytes.
 * Supports primary + secondary rotation secrets using constant-time `crypto.timingSafeEqual`.
 * Fails closed on missing secret, invalid tolerance (non-positive/NaN), non-raw body,
 * malformed header, replay window violation, or HMAC mismatch.
 */
function assertValidWebhookSignature(rawBody, signatureHeader, secretOrSecrets, options = {}) {
  const secrets = normalizeWebhookSecrets(secretOrSecrets);
  const toleranceSeconds = normalizeToleranceSeconds(options.toleranceSeconds, secrets);
  const maxPayloadBytes = normalizeMaxPayloadBytes(options.maxPayloadBytes, secrets);

  const nowSeconds =
    options.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : options.nowSeconds;
  if (typeof nowSeconds !== 'number' || !Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      'Webhook nowSeconds must be a non-negative integer Unix timestamp.',
      { secrets },
    );
  }

  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new PaymosWebhookSignatureError(
      'raw_body_required',
      'Webhook verification requires the exact raw UTF-8 string or Buffer body. Configure the upstream HTTP input node to preserve raw bytes instead of parsing JSON.',
      { status: 400, secrets },
    );
  }

  if (bodyBuffer.byteLength > maxPayloadBytes) {
    throw new PaymosWebhookPayloadError(
      'payload_too_large',
      `Webhook payload exceeds maximum allowed size of ${maxPayloadBytes} bytes.`,
      { status: 413, secrets },
    );
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (!parsed) {
    throw new PaymosWebhookSignatureError(
      'invalid_header',
      'X-Webhook-Signature header is missing or malformed.',
      { secrets },
    );
  }

  if (Math.abs(nowSeconds - parsed.timestamp) > toleranceSeconds) {
    throw new PaymosWebhookSignatureError(
      'timestamp_out_of_range',
      'Webhook timestamp is outside the allowed replay tolerance window.',
      { secrets },
    );
  }

  // Constant-time evaluation across every configured secret and every v1 candidate
  // without early short-circuit returns.
  let matched = false;
  let matchedSecretIndex = -1;
  const timestampPrefix = `${parsed.timestamp}.`;

  for (let secretIdx = 0; secretIdx < secrets.length; secretIdx += 1) {
    const expected = createHmac('sha256', secrets[secretIdx])
      .update(timestampPrefix, 'utf8')
      .update(bodyBuffer)
      .digest();

    for (let sigIdx = 0; sigIdx < parsed.signatures.length; sigIdx += 1) {
      const candidate = Buffer.from(parsed.signatures[sigIdx], 'hex');
      if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        matched = true;
        if (matchedSecretIndex === -1) {
          matchedSecretIndex = secretIdx;
        }
      }
    }
  }

  if (!matched) {
    throw new PaymosWebhookSignatureError(
      'signature_mismatch',
      'Webhook signature does not match the raw request body.',
      { secrets },
    );
  }

  return {
    timestamp: parsed.timestamp,
    matchedSecretSlot: matchedSecretIndex === 0 ? 'primary' : 'secondary',
  };
}

/**
 * Boolean convenience wrapper around `assertValidWebhookSignature`. Always fails closed.
 */
function verifyWebhookSignature(rawBody, signatureHeader, secretOrSecrets, options = {}) {
  try {
    assertValidWebhookSignature(rawBody, signatureHeader, secretOrSecrets, options);
    return true;
  } catch {
    return false;
  }
}

/**
 * Decodes and validates a Paymos webhook JSON envelope with bounded size,
 * strict UTF-8, bounded nesting depth (<=32), prototype-pollution blocking,
 * and canonical 18-event-type validation.
 */
function parseWebhookPayload(rawBody, options = {}) {
  const maxPayloadBytes = normalizeMaxPayloadBytes(options.maxPayloadBytes);
  const maxDepth =
    Number.isSafeInteger(options.maxDepth) && options.maxDepth >= 1 && options.maxDepth <= 64
      ? options.maxDepth
      : PAYMOS_MAX_JSON_DEPTH;

  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new PaymosWebhookPayloadError(
      'raw_body_required',
      'Webhook payload must be a raw UTF-8 string, Buffer, or Uint8Array.',
    );
  }
  if (bodyBuffer.byteLength === 0) {
    throw new PaymosWebhookPayloadError('invalid_payload', 'Webhook payload cannot be empty.');
  }

  const parsedResult = safeJsonParse(bodyBuffer, {
    maxBytes: maxPayloadBytes,
    maxDepth,
    rejectPrototypeKeys: true,
  });

  if (!parsedResult.ok) {
    switch (parsedResult.reason) {
      case 'payload_too_large':
        throw new PaymosWebhookPayloadError(
          'payload_too_large',
          `Webhook payload exceeds maximum allowed size of ${maxPayloadBytes} bytes.`,
          { status: 413 },
        );
      case 'invalid_utf8':
        throw new PaymosWebhookPayloadError(
          'invalid_utf8',
          'Webhook payload is not valid UTF-8.',
        );
      case 'max_depth_exceeded':
        throw new PaymosWebhookPayloadError(
          'invalid_payload',
          `Webhook JSON payload exceeds maximum nesting depth of ${maxDepth}.`,
        );
      case 'prototype_pollution_blocked':
        throw new PaymosWebhookPayloadError(
          'invalid_payload',
          'Webhook JSON payload contains disallowed prototype property keys.',
        );
      default:
        throw new PaymosWebhookPayloadError(
          'invalid_json',
          'Webhook payload is not valid JSON.',
        );
    }
  }

  const parsed = parsedResult.value;
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError('invalid_payload', 'Webhook payload must be a JSON object.');
  }

  const hasOwn = (key) => Object.prototype.hasOwnProperty.call(parsed, key);

  if (
    !hasOwn('event_id') ||
    typeof parsed.event_id !== 'string' ||
    parsed.event_id.trim() === '' ||
    CONTROL_CHAR_RE.test(parsed.event_id)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_id" must be a non-empty string.',
    );
  }

  if (
    !hasOwn('event_type') ||
    typeof parsed.event_type !== 'string' ||
    parsed.event_type.trim() === '' ||
    PROTOTYPE_PROPERTY_NAMES.has(parsed.event_type)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is missing or invalid.',
    );
  }

  if (!options.allowUnknownEventTypes && !isPaymosWebhookEventType(parsed.event_type)) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is not a recognized canonical Paymos webhook event type.',
    );
  }

  if (
    !hasOwn('version') ||
    typeof parsed.version !== 'number' ||
    !Number.isSafeInteger(parsed.version) ||
    parsed.version < 1
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "version" must be an integer >= 1.',
    );
  }

  if (
    !hasOwn('occurred_at') ||
    typeof parsed.occurred_at !== 'number' ||
    !Number.isSafeInteger(parsed.occurred_at) ||
    parsed.occurred_at < 0
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "occurred_at" must be a non-negative integer.',
    );
  }

  if (
    !hasOwn('data') ||
    parsed.data === null ||
    typeof parsed.data !== 'object' ||
    Array.isArray(parsed.data)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "data" must be a JSON object.',
    );
  }

  return parsed;
}

/**
 * Verifies the `X-Webhook-Signature` header over exact raw bytes FIRST,
 * then parses and validates the Paymos webhook envelope.
 */
function constructWebhookEvent(rawBody, signatureHeader, secretOrSecrets, options = {}) {
  const verified = assertValidWebhookSignature(rawBody, signatureHeader, secretOrSecrets, options);
  const event = parseWebhookPayload(rawBody, {
    allowUnknownEventTypes: options.allowUnknownEventTypes,
    maxPayloadBytes: options.maxPayloadBytes,
    maxDepth: options.maxDepth,
  });
  return {
    event,
    timestamp: verified.timestamp,
    matchedSecretSlot: verified.matchedSecretSlot,
  };
}

module.exports = {
  isPaymosWebhookEventType,
  extractWebhookSignatureHeader,
  parseWebhookSignatureHeader,
  assertValidWebhookSignature,
  verifyWebhookSignature,
  parseWebhookPayload,
  constructWebhookEvent,
};
