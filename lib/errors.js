'use strict';

const {
  PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS,
  PAYMOS_HTTP_ERROR_CODES,
  PAYMOS_MAX_TIMER_DELAY_MS,
  PAYMOS_PROBLEM_CONTENT_TYPE,
  PAYMOS_PROBLEM_TYPE_BASE,
} = require('./constants');

const REDACTED = '[REDACTED]';
const MAX_OBFUSCATION_DECODE_PASSES = 6;

// Fixed-length lookbehinds (linear O(N)) catch Paymos keys/secrets in plain text,
// after JSON whitespace escapes (\b,\f,\n,\r,\t), or after refused control escapes.
const SECRET_PATTERN =
  /(?:(?<![A-Za-z0-9_])|(?<=(?<!\\)\\[bfnrt])|(?<=%(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\u00(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\x(?:[0189][0-9a-fA-F]|7[fF])))(?:(?:pk|rk|sk|rs)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})(?![A-Za-z0-9_+/=-])/gi;

const AUTH_HEADER_PATTERN = /(HMAC-SHA256\s+)[^\s,"'}]+/gi;

const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;

const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const PRE_REDACTED_HEADERS = new WeakSet();

const STATUS_TITLES = Object.freeze(
  Object.assign(Object.create(null), {
    400: 'Bad Request',
    401: 'Unauthorized',
    403: 'Forbidden',
    404: 'Not Found',
    409: 'Conflict',
    410: 'Gone',
    413: 'Payload Too Large',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
  }),
);

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rfc3986EncodeSecret(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function replaceCaseInsensitivePercentVariant(target, encoded) {
  if (!encoded.includes('%')) {
    return target.split(encoded).join(REDACTED);
  }
  const pattern = encoded
    .split(/(%[0-9a-fA-F]{2})/g)
    .map((part) => {
      if (/^%[0-9a-fA-F]{2}$/.test(part)) {
        const upper = part.toUpperCase();
        const lower = part.toLowerCase();
        return upper === lower
          ? escapeRegExp(part)
          : `(?:${escapeRegExp(upper)}|${escapeRegExp(lower)})`;
      }
      return escapeRegExp(part);
    })
    .join('');
  return target.replace(new RegExp(pattern, 'g'), REDACTED);
}

function redactExplicitSecrets(input, secrets) {
  if (!Array.isArray(secrets) || secrets.length === 0) {
    return input;
  }
  const sorted = secrets
    .filter((s) => typeof s === 'string' && s.length > 0)
    .sort((a, b) => b.length - a.length);

  let output = input;
  for (const secret of sorted) {
    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded !== secret && urlEncoded.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, urlEncoded);
    }

    const rfc3986 = rfc3986EncodeSecret(secret);
    if (rfc3986 !== urlEncoded && rfc3986 !== secret && rfc3986.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, rfc3986);
    }

    const slashEscaped = secret.replaceAll('/', '\\/');
    if (slashEscaped !== secret) {
      output = output.split(slashEscaped).join(REDACTED);
    }

    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret && jsonEscaped.length > 0) {
      output = output.split(jsonEscaped).join(REDACTED);
      const jsonSlashEscaped = jsonEscaped.replaceAll('/', '\\/');
      if (jsonSlashEscaped !== jsonEscaped) {
        output = output.split(jsonSlashEscaped).join(REDACTED);
      }
    }

    output = output.split(secret).join(REDACTED);
  }

  return output;
}

function redactSecretPatterns(input) {
  return input
    .replace(AUTH_HEADER_PATTERN, `$1${REDACTED}`)
    .replace(SECRET_PATTERN, REDACTED);
}

function decodePrintableCodePoint(hex, fallback) {
  const code = Number.parseInt(hex, 16);
  // Refuse C0 (0x00..0x1F), DEL (0x7F), and C1 (0x80..0x9F) control bytes.
  if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
    return fallback;
  }
  return String.fromCharCode(code);
}

function decodeObfuscationsBounded(input, maxPasses = MAX_OBFUSCATION_DECODE_PASSES) {
  let current = input;
  for (let pass = 0; pass < maxPasses; pass += 1) {
    let next = current.replace(/(?<!\\)\\+u([0-9a-fA-F]{4})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/(?<!\\)\\+x([0-9a-fA-F]{2})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/\\\//g, '/');
    next = next.replace(/%([0-9a-fA-F]{2})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

/**
 * Redacts explicit secret values and Paymos credential patterns across verbatim,
 * JSON-escaped, slash-escaped, Unicode/hex-escaped, and percent-encoded forms.
 */
function redactSecrets(input, secrets = []) {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }

  const afterExplicit = redactExplicitSecrets(input, secrets);
  const directRedacted = redactSecretPatterns(afterExplicit);
  const decoded = decodeObfuscationsBounded(afterExplicit);
  const decodedRedacted = redactSecretPatterns(redactExplicitSecrets(decoded, secrets));

  if (decodedRedacted !== decoded && decodeObfuscationsBounded(directRedacted) !== decodedRedacted) {
    return decodedRedacted;
  }

  return directRedacted;
}

function sanitizeHeaders(headers, secrets = []) {
  const safe = new Headers();
  if (headers && typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      if (SENSITIVE_HEADER_RE.test(key)) {
        safe.set(key, REDACTED);
      } else {
        safe.set(key, redactSecrets(String(value), secrets));
      }
    });
  }
  return safe;
}

function sanitizeErrorCause(cause, secrets = []) {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(redactSecrets(cause.message, secrets));
    safeCause.name = redactSecrets(cause.name || 'Error', secrets);
    return safeCause;
  }
  return new Error(redactSecrets(String(cause), secrets));
}

function sanitizeCodeToken(code, fallback = 'internal_error') {
  if (typeof code === 'string' && /^[a-z0-9_.-]{1,64}$/i.test(code)) {
    return code;
  }
  return fallback;
}

/**
 * Builds an RFC 9457 ProblemDetails object with canonical Paymos error type URI
 * and guaranteed secret redaction.
 */
function createProblemDetails({
  status = 500,
  code,
  title,
  detail,
  field,
  errors,
  traceId,
  secrets = [],
}) {
  const safeStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  const defaultCode = PAYMOS_HTTP_ERROR_CODES[safeStatus] || 'internal_error';
  const safeCode = sanitizeCodeToken(code, defaultCode);
  const safeTitle =
    typeof title === 'string' && title.trim() !== ''
      ? redactSecrets(title.trim(), secrets)
      : STATUS_TITLES[safeStatus] || 'Error';
  const safeDetail =
    typeof detail === 'string' && detail.trim() !== ''
      ? redactSecrets(detail.trim(), secrets)
      : safeTitle;

  const problem = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`,
    title: safeTitle,
    status: safeStatus,
    detail: safeDetail,
    code: safeCode,
  };

  if (typeof field === 'string') {
    problem.field = redactSecrets(field, secrets);
  } else if (field === null) {
    problem.field = null;
  }

  if (Array.isArray(errors) && errors.length > 0) {
    problem.errors = normalizeProblemErrors(errors, secrets);
  }

  if (typeof traceId === 'string' && traceId.trim() !== '') {
    problem.trace_id = redactSecrets(traceId.trim(), secrets);
  }

  return problem;
}

function createProblemHttpHeaders() {
  return {
    'Content-Type': PAYMOS_PROBLEM_CONTENT_TYPE,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  };
}

function normalizeProblemErrors(rawErrors, secrets = []) {
  if (!Array.isArray(rawErrors)) {
    return [];
  }
  const valid = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const code = typeof item.code === 'string' ? redactSecrets(item.code, secrets) : '';
    const message = typeof item.message === 'string' ? redactSecrets(item.message, secrets) : '';
    const field =
      typeof item.field === 'string'
        ? redactSecrets(item.field, secrets)
        : item.field === null
          ? null
          : undefined;
    if (code !== '' || message !== '') {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

function redactProblemDetails(problem, secrets = []) {
  if (problem === null || typeof problem !== 'object' || Array.isArray(problem)) {
    return null;
  }
  const cloned = {};
  if (typeof problem.type === 'string') cloned.type = redactSecrets(problem.type, secrets);
  if (typeof problem.title === 'string') cloned.title = redactSecrets(problem.title, secrets);
  if (typeof problem.status === 'number' && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === 'string') cloned.detail = redactSecrets(problem.detail, secrets);
  if (typeof problem.code === 'string') cloned.code = redactSecrets(problem.code, secrets);
  if (typeof problem.field === 'string') {
    cloned.field = redactSecrets(problem.field, secrets);
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === 'string') {
    cloned.trace_id = redactSecrets(problem.trace_id, secrets);
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  }
  return cloned;
}

function parseProblemDetails(rawBody, secrets = []) {
  if (typeof rawBody !== 'string' || rawBody.trim() === '') {
    return null;
  }
  try {
    const parsed = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed, secrets);
  } catch {
    return null;
  }
}

function parseRetryAfterSecondsUnbounded(headerValue, nowMs = Date.now()) {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : null;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.max(0, Math.ceil((dateMs - nowMs) / 1000));
}

function parseRetryAfterMs(
  headerValue,
  nowMs = Date.now(),
  maxDelayMs = PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS,
) {
  if (!headerValue) {
    return null;
  }
  const effectiveCap =
    Number.isFinite(maxDelayMs) && maxDelayMs >= 0
      ? Math.min(Math.floor(maxDelayMs), PAYMOS_MAX_TIMER_DELAY_MS)
      : PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS;

  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) {
      return effectiveCap;
    }
    const delayMs = seconds * 1000;
    if (!Number.isFinite(delayMs) || delayMs > effectiveCap) {
      return effectiveCap;
    }
    return delayMs;
  }

  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }

  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, dateMs - nowMs), effectiveCap);
}

class PaymosError extends Error {
  constructor(message, options = {}) {
    const secrets = Array.isArray(options.secrets) ? options.secrets : [];
    const safeMessage = redactSecrets(String(message), secrets);
    const safeCause = sanitizeErrorCause(options.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
    this.status =
      Number.isInteger(options.status) && options.status >= 400 && options.status <= 599
        ? options.status
        : 500;
    this.code = sanitizeCodeToken(
      options.code,
      PAYMOS_HTTP_ERROR_CODES[this.status] || 'internal_error',
    );
    this.field = typeof options.field === 'string' ? redactSecrets(options.field, secrets) : undefined;
    this.problem = createProblemDetails({
      status: this.status,
      code: this.code,
      title: options.title,
      detail: safeMessage,
      field: this.field,
      errors: options.errors,
      traceId: options.traceId,
      secrets,
    });
  }

  toProblemDetails() {
    return { ...this.problem };
  }

  toJSON() {
    return {
      name: this.name,
      status: this.status,
      code: this.code,
      message: this.message,
      problem: this.toProblemDetails(),
    };
  }

  [CUSTOM_INSPECT_SYMBOL]() {
    return this.toJSON();
  }
}

class PaymosConfigurationError extends PaymosError {
  constructor(message, options = {}) {
    super(message, {
      status: options.status ?? 400,
      code: options.code ?? 'configuration_error',
      title: options.title ?? 'Configuration Error',
      field: options.field,
      secrets: options.secrets,
      cause: options.cause,
    });
  }
}

class PaymosWebhookSignatureError extends PaymosError {
  constructor(code, message, options = {}) {
    const status =
      options.status ??
      (code === 'missing_secret' || code === 'invalid_options'
        ? 500
        : code === 'invalid_body'
          ? 400
          : 401);
    super(message, {
      status,
      code,
      title: options.title ?? (status === 401 ? 'Webhook Verification Failed' : STATUS_TITLES[status]),
      secrets: options.secrets,
      cause: options.cause,
    });
  }
}

class PaymosWebhookPayloadError extends PaymosError {
  constructor(code, message, options = {}) {
    const status = options.status ?? (code === 'payload_too_large' ? 413 : 400);
    super(message, {
      status,
      code,
      title: options.title ?? STATUS_TITLES[status] ?? 'Invalid Webhook Payload',
      secrets: options.secrets,
      cause: options.cause,
    });
  }
}

class PaymosApiError extends PaymosError {
  constructor(status, message, problem, headers, rawBody, secrets = []) {
    const isPreRedacted = PRE_REDACTED_HEADERS.delete(headers);
    const safeProblemInput = isPreRedacted ? problem : redactProblemDetails(problem, secrets);
    const resolvedCode = sanitizeCodeToken(
      safeProblemInput?.code,
      PAYMOS_HTTP_ERROR_CODES[status] || 'api_error',
    );
    super(message, {
      status,
      code: resolvedCode,
      title: safeProblemInput?.title,
      field: safeProblemInput?.field,
      errors: safeProblemInput?.errors,
      traceId: safeProblemInput?.trace_id,
      secrets,
    });

    this.type = this.problem.type;
    this.title = this.problem.title;
    this.detail = this.problem.detail;
    this.errors = this.problem.errors ?? [];
    this.traceId = this.problem.trace_id;
    this.upstreamProblem = safeProblemInput;
    this.headers = isPreRedacted ? headers : sanitizeHeaders(headers, secrets);
    this.rawBody = isPreRedacted ? rawBody : redactSecrets(String(rawBody ?? ''), secrets);
  }

  get retryAfterSeconds() {
    return parseRetryAfterSecondsUnbounded(this.headers.get('retry-after'));
  }

  toJSON() {
    return {
      name: this.name,
      status: this.status,
      type: this.type,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      message: this.message,
      problem: this.toProblemDetails(),
    };
  }
}

function buildApiError(status, rawBody, headers, secrets = []) {
  const problem = parseProblemDetails(rawBody, secrets);
  const safeBody = redactSecrets(String(rawBody ?? ''), secrets);
  const safeHeaders = sanitizeHeaders(headers, secrets);
  PRE_REDACTED_HEADERS.add(safeHeaders);

  if (problem) {
    const normalizedErrors = problem.errors ?? [];
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join('; ')
        : '';
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status}).`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, safeHeaders, safeBody, secrets);
  }

  return new PaymosApiError(
    status,
    `Paymos API returned HTTP ${status}.`,
    null,
    safeHeaders,
    safeBody,
    secrets,
  );
}

/**
 * Converts any thrown value into a safe RFC 9457 ProblemDetails object.
 * Never reflects raw untrusted native Error messages.
 */
function toSafeProblemDetails(caught, secrets = []) {
  if (caught instanceof PaymosError) {
    return redactProblemDetails(caught.toProblemDetails(), secrets);
  }
  return createProblemDetails({
    status: 500,
    code: 'internal_error',
    title: 'Internal Server Error',
    detail: 'An unexpected error occurred while processing the Paymos request.',
    secrets,
  });
}

module.exports = {
  REDACTED,
  redactSecrets,
  sanitizeHeaders,
  sanitizeErrorCause,
  createProblemDetails,
  createProblemHttpHeaders,
  normalizeProblemErrors,
  redactProblemDetails,
  parseProblemDetails,
  parseRetryAfterMs,
  parseRetryAfterSecondsUnbounded,
  PaymosError,
  PaymosConfigurationError,
  PaymosWebhookSignatureError,
  PaymosWebhookPayloadError,
  PaymosApiError,
  buildApiError,
  toSafeProblemDetails,
};
