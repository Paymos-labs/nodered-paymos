'use strict';

const { createHash, createHmac } = require('node:crypto');
const { PAYMOS_REQUEST_TIMESTAMP_HEADER } = require('./constants');

const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;

/**
 * Encodes a string per RFC 3986 (including ! ' ( ) *).
 */
function rfc3986Encode(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Encodes a single URI path segment per RFC 3986.
 */
function encodePathSegment(value) {
  return rfc3986Encode(value);
}

/**
 * Builds a canonical RFC 3986 query string with sorted keys and sorted repeated values.
 * Returns "" when empty or "?..." with leading question mark when non-empty.
 */
function buildCanonicalQuery(params) {
  if (!params || typeof params !== 'object') {
    return '';
  }

  const parts = [];
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const key of keys) {
    const raw = params[key];
    if (raw === undefined || raw === null) {
      continue;
    }

    const values = Array.isArray(raw)
      ? [...raw].map(String).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      : [String(raw)];

    if (values.length === 0) {
      throw new TypeError(`Paymos query filter "${key}" cannot be an empty array.`);
    }

    for (const val of values) {
      if (val === '') {
        throw new TypeError(`Paymos query filter "${key}" cannot be empty.`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(val)}`);
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

/**
 * Computes lowercase hex SHA-256 of exact UTF-8 request body bytes.
 * Returns EMPTY STRING "" when there is no body (NEVER sha256("") = e3b0c442...).
 */
function sha256BodyHash(body = '') {
  if (typeof body === 'string') {
    if (body.length === 0) {
      return '';
    }
    return createHash('sha256').update(body, 'utf8').digest('hex');
  }

  if (Buffer.isBuffer(body) || body instanceof Uint8Array) {
    if (body.byteLength === 0) {
      return '';
    }
    return createHash('sha256').update(body).digest('hex');
  }

  throw new TypeError('Request body must be a string, Buffer, or Uint8Array.');
}

/**
 * Builds canonical Paymos string-to-sign:
 * "{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_?}\n{body_hash}"
 */
function buildStringToSign(timestamp, method, path, query = '', body = '') {
  const bodyHash = sha256BodyHash(body);
  return `${String(timestamp)}\n${String(method).toUpperCase()}\n${path}\n${query}\n${bodyHash}`;
}

function normalizeCanonicalTimestamp(timestamp) {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return String(timestamp);
  }

  if (typeof timestamp === 'string') {
    if (!CANONICAL_NON_NEGATIVE_INT_RE.test(timestamp)) {
      throw new TypeError(
        'Paymos request timestamp must be a canonical non-negative integer string.',
      );
    }
    const parsed = Number(timestamp);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return timestamp;
  }

  throw new TypeError(
    'Paymos request timestamp must be a non-negative safe integer or integer string.',
  );
}

/**
 * Computes base64-encoded HMAC-SHA256 signature for a canonical Paymos string-to-sign.
 */
function signCanonicalString(apiSecret, stringToSign) {
  if (
    typeof apiSecret !== 'string' ||
    apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(apiSecret)
  ) {
    throw new TypeError(
      'Paymos API secret must be a non-empty string without control characters.',
    );
  }
  return createHmac('sha256', apiSecret).update(stringToSign, 'utf8').digest('base64');
}

/**
 * Computes canonical Authorization ("HMAC-SHA256 <key>:<base64>") and X-Request-Timestamp headers.
 */
function signRequestHeaders(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('signRequestHeaders input is required.');
  }
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      'Paymos API key must be a non-empty string without whitespace, colons, or control characters.',
    );
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(input.apiSecret)
  ) {
    throw new TypeError(
      'Paymos API secret must be a non-empty string without control characters.',
    );
  }

  const timestampStr = normalizeCanonicalTimestamp(input.timestamp);
  const query = input.query ?? '';
  const body = input.body ?? '';
  const stringToSign = buildStringToSign(timestampStr, input.method, input.path, query, body);
  const signature = signCanonicalString(input.apiSecret, stringToSign);

  return {
    Authorization: `HMAC-SHA256 ${input.apiKey}:${signature}`,
    [PAYMOS_REQUEST_TIMESTAMP_HEADER]: timestampStr,
    signature,
    stringToSign,
  };
}

module.exports = {
  rfc3986Encode,
  encodePathSegment,
  buildCanonicalQuery,
  sha256BodyHash,
  buildStringToSign,
  signCanonicalString,
  signRequestHeaders,
};
