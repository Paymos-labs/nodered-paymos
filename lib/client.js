'use strict';

const {
  PAYMOS_API_ORIGIN,
  PAYMOS_DEFAULT_BASE_DELAY_MS,
  PAYMOS_DEFAULT_MAX_RETRIES,
  PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_MAX_JSON_DEPTH,
  PAYMOS_MAX_RESPONSE_BYTES,
  PAYMOS_MAX_RETRIES_LIMIT,
  PAYMOS_MAX_TIMEOUT_MS,
  PAYMOS_MAX_TIMER_DELAY_MS,
  PAYMOS_MIN_TIMEOUT_MS,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_USER_AGENT,
} = require('./constants');
const {
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  parseRetryAfterMs,
} = require('./errors');
const { buildCanonicalQuery, encodePathSegment, signRequestHeaders } = require('./signing');
const {
  assertCanonicalApiOrigin,
  assertPaymentCredentials,
  assertPayoutCredentials,
  assertSandboxPaymentKey,
  assertValidPaymentUrl,
  isAcceptedCryptoAsset,
  isFiatCurrency,
  safeJsonParse,
  validateAmountForCurrency,
  validateCurrency,
  validateDepositNetwork,
  validateEnvironment,
  validateIdentifier,
  validatePath,
} = require('./validation');

const SAFE_IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const SIMULATE_STAGE_SET = new Set(PAYMOS_SIMULATE_INVOICE_STAGES);
const INVOICE_STATUS_SET = new Set(PAYMOS_INVOICE_STATUSES);
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');

function shouldRetryStatus(method, status) {
  if (status === 429) {
    return method === 'POST' || SAFE_IDEMPOTENT_METHODS.has(method);
  }
  return status >= 500 && status <= 599 && SAFE_IDEMPOTENT_METHODS.has(method);
}

function defaultSleep(ms, signal) {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(signal.reason || new Error('Request aborted.'));
      return;
    }
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject((signal && signal.reason) || new Error('Request aborted.'));
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

async function cancelBodySafely(response) {
  try {
    if (response && response.body && typeof response.body.cancel === 'function') {
      await response.body.cancel();
    }
  } catch {
    // Ignore cancellation failures.
  }
}

async function readBoundedResponseBuffer(response, maxResponseBytes, secrets) {
  const contentLength = response.headers ? response.headers.get('content-length') : null;
  if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
    if (Number(contentLength.trim()) > maxResponseBytes) {
      await cancelBodySafely(response);
      throw new PaymosError(
        `Paymos API response exceeded the ${maxResponseBytes}-byte limit.`,
        { status: 502, code: 'response_too_large', title: 'Response Too Large', secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (!value || value.byteLength === 0) {
          continue;
        }
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API response exceeded the ${maxResponseBytes}-byte limit.`,
            { status: 502, code: 'response_too_large', title: 'Response Too Large', secrets },
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (let i = 0; i < chunks.length; i += 1) {
      combined.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return Buffer.from(combined.buffer, combined.byteOffset, combined.byteLength);
  }

  const text = await response.text();
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength > maxResponseBytes) {
    throw new PaymosError(
      `Paymos API response exceeded the ${maxResponseBytes}-byte limit.`,
      { status: 502, code: 'response_too_large', title: 'Response Too Large', secrets },
    );
  }
  return buf;
}

function normalizeProductItem(item, currency, index) {
  if (item === null || typeof item !== 'object' || Array.isArray(item)) {
    throw new PaymosConfigurationError(`products[${index}] must be a plain object.`, {
      code: 'invalid_products',
      field: 'products',
    });
  }
  if (
    typeof item.title !== 'string' ||
    item.title.trim() === '' ||
    CONTROL_CHAR_RE.test(item.title)
  ) {
    throw new PaymosConfigurationError(`products[${index}].title must be a non-empty string.`, {
      code: 'invalid_products',
      field: 'products',
    });
  }
  if (!Number.isSafeInteger(item.quantity) || item.quantity < 1) {
    throw new PaymosConfigurationError(
      `products[${index}].quantity must be a positive integer.`,
      { code: 'invalid_products', field: 'products' },
    );
  }
  const unitAmount = validateAmountForCurrency(item.unit_amount, currency, {
    allowZero: true,
    fieldName: `products[${index}].unit_amount`,
  });

  const normalized = {
    title: item.title.trim(),
    quantity: item.quantity,
    unit_amount: unitAmount,
  };
  // Per contract.json products_wire.omit_null_optional_item_fields: omit description when null/undefined.
  if (typeof item.description === 'string') {
    if (CONTROL_CHAR_RE.test(item.description)) {
      throw new PaymosConfigurationError(
        `products[${index}].description must not contain control characters.`,
        { code: 'invalid_products', field: 'products' },
      );
    }
    normalized.description = item.description;
  }
  return normalized;
}

function validateInvoiceResponse(data, secrets) {
  if (
    data &&
    typeof data === 'object' &&
    typeof data.payment_url === 'string' &&
    data.payment_url.length > 0
  ) {
    assertValidPaymentUrl(data.payment_url, secrets);
  }
  return data;
}

class PaymosClient {
  #apiKey;
  #apiSecret;

  constructor(options = {}) {
    if (!options || typeof options !== 'object') {
      throw new PaymosConfigurationError('PaymosClient options are required.');
    }

    // Fail-closed canonical origin lock (zero arbitrary SSRF baseUrl override).
    this.apiOrigin = assertCanonicalApiOrigin(options.baseUrl);
    this.environment = validateEnvironment(options.environment || 'sandbox');
    this.keyMode = options.keyMode || 'payment'; // 'payment' | 'payout' | 'public'

    if (this.keyMode === 'payment') {
      const creds = assertPaymentCredentials(options.apiKey, options.apiSecret, this.environment, [
        options.apiKey,
        options.apiSecret,
      ]);
      this.#apiKey = creds.apiKey;
      this.#apiSecret = creds.apiSecret;
    } else if (this.keyMode === 'payout') {
      const creds = assertPayoutCredentials(options.apiKey, options.apiSecret, this.environment, [
        options.apiKey,
        options.apiSecret,
      ]);
      this.#apiKey = creds.apiKey;
      this.#apiSecret = creds.apiSecret;
    } else if (this.keyMode === 'public') {
      this.#apiKey = '';
      this.#apiSecret = '';
    } else {
      throw new PaymosConfigurationError('Invalid client keyMode.', { code: 'invalid_key_mode' });
    }

    const timeoutMs = options.timeoutMs === undefined ? PAYMOS_DEFAULT_TIMEOUT_MS : options.timeoutMs;
    if (
      typeof timeoutMs !== 'number' ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < PAYMOS_MIN_TIMEOUT_MS ||
      timeoutMs > PAYMOS_MAX_TIMEOUT_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${PAYMOS_MIN_TIMEOUT_MS} and ${PAYMOS_MAX_TIMEOUT_MS}.`,
        { code: 'invalid_timeout', field: 'timeoutMs' },
      );
    }
    this.timeoutMs = timeoutMs;

    const maxRetries =
      options.maxRetries === undefined ? PAYMOS_DEFAULT_MAX_RETRIES : options.maxRetries;
    if (
      typeof maxRetries !== 'number' ||
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > PAYMOS_MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
        { code: 'invalid_retries', field: 'maxRetries' },
      );
    }
    this.maxRetries = maxRetries;

    const baseDelayMs =
      options.baseDelayMs === undefined ? PAYMOS_DEFAULT_BASE_DELAY_MS : options.baseDelayMs;
    if (
      typeof baseDelayMs !== 'number' ||
      !Number.isSafeInteger(baseDelayMs) ||
      baseDelayMs < 0 ||
      baseDelayMs > PAYMOS_MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError('baseDelayMs must be a non-negative integer.', {
        code: 'invalid_retries',
      });
    }
    this.baseDelayMs = baseDelayMs;

    const maxRetryDelayMs =
      options.maxRetryDelayMs === undefined
        ? PAYMOS_DEFAULT_MAX_RETRY_DELAY_MS
        : options.maxRetryDelayMs;
    if (
      typeof maxRetryDelayMs !== 'number' ||
      !Number.isSafeInteger(maxRetryDelayMs) ||
      maxRetryDelayMs < 0 ||
      maxRetryDelayMs > PAYMOS_MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError('maxRetryDelayMs must be a non-negative integer.', {
        code: 'invalid_retries',
      });
    }
    this.maxRetryDelayMs = maxRetryDelayMs;

    const maxResponseBytes =
      options.maxResponseBytes === undefined ? PAYMOS_MAX_RESPONSE_BYTES : options.maxResponseBytes;
    if (
      typeof maxResponseBytes !== 'number' ||
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1 ||
      maxResponseBytes > PAYMOS_MAX_RESPONSE_BYTES
    ) {
      throw new PaymosConfigurationError(
        `maxResponseBytes must be an integer between 1 and ${PAYMOS_MAX_RESPONSE_BYTES}.`,
        { code: 'invalid_response_limit' },
      );
    }
    this.maxResponseBytes = maxResponseBytes;

    const userAgent = options.userAgent === undefined ? PAYMOS_USER_AGENT : options.userAgent;
    if (typeof userAgent !== 'string' || userAgent.trim() === '' || CONTROL_CHAR_RE.test(userAgent)) {
      throw new PaymosConfigurationError(
        'userAgent must be a non-empty string without control characters.',
        { code: 'invalid_user_agent' },
      );
    }
    this.userAgent = userAgent;

    const fetchImpl = options.fetch || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
      throw new PaymosConfigurationError('A Fetch implementation is required (Node.js >= 20).', {
        code: 'missing_fetch',
      });
    }
    this.fetchImpl = fetchImpl;
    this.clock = typeof options.clock === 'function' ? options.clock : Date.now;
    this.sleep = typeof options.sleep === 'function' ? options.sleep : defaultSleep;
  }

  #getSecrets() {
    const out = [];
    if (this.#apiKey) out.push(this.#apiKey);
    if (this.#apiSecret) out.push(this.#apiSecret);
    return out;
  }

  toJSON() {
    return {
      name: 'PaymosClient',
      apiOrigin: this.apiOrigin,
      environment: this.environment,
      keyMode: this.keyMode,
      timeoutMs: this.timeoutMs,
      maxRetries: this.maxRetries,
      maxResponseBytes: this.maxResponseBytes,
    };
  }

  [CUSTOM_INSPECT_SYMBOL]() {
    return this.toJSON();
  }

  /**
   * Executes a canonical Paymos Merchant API request on `https://api.paymos.io`
   * with redirect refusal (`redirect: 'manual'`, zero retries on 3xx),
   * 4 MiB streaming response cap, prototype/depth-safe JSON parsing, and full redaction.
   */
  async request(options) {
    if (!options || typeof options !== 'object') {
      throw new PaymosConfigurationError('Request options are required.');
    }

    const path = validatePath(options.path);
    const method = String(options.method || 'GET').toUpperCase();
    const queryString = options.query ? buildCanonicalQuery(options.query) : '';
    const bodyString = options.body === undefined ? '' : JSON.stringify(options.body);
    const url = `${PAYMOS_API_ORIGIN}${path}${queryString}`;

    const maxRetries = options.maxRetries === undefined ? this.maxRetries : options.maxRetries;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > PAYMOS_MAX_RETRIES_LIMIT) {
      throw new PaymosConfigurationError(
        `Request maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
      );
    }

    const authenticated = options.authenticated !== false;
    const secrets = this.#getSecrets();

    if (authenticated && (!this.#apiKey || !this.#apiSecret)) {
      throw new PaymosConfigurationError(
        'Authenticated Paymos API requests require configured API credentials.',
        { status: 401, code: 'missing_credentials', secrets },
      );
    }

    let attempt = 0;

    while (true) {
      if (options.signal && options.signal.aborted) {
        throw new PaymosError('Paymos API request was aborted.', {
          status: 504,
          code: 'request_aborted',
          cause: options.signal.reason,
          secrets,
        });
      }

      const headers = new Headers({
        Accept: 'application/json',
        'User-Agent': this.userAgent,
      });

      if (authenticated) {
        const timestamp = Math.floor(this.clock() / 1000);
        const signed = signRequestHeaders({
          apiKey: this.#apiKey,
          apiSecret: this.#apiSecret,
          timestamp,
          method,
          path,
          query: queryString,
          body: bodyString,
        });
        headers.set('Authorization', signed.Authorization);
        headers.set(PAYMOS_REQUEST_TIMESTAMP_HEADER, signed[PAYMOS_REQUEST_TIMESTAMP_HEADER]);
      }

      if (bodyString !== '') {
        headers.set('Content-Type', 'application/json');
      }

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => {
        controller.abort(new Error('Paymos API request timed out.'));
      }, this.timeoutMs);

      const onCallerAbort = () => {
        controller.abort(
          (options.signal && options.signal.reason) || new Error('Paymos API request aborted.'),
        );
      };
      if (options.signal) {
        options.signal.addEventListener('abort', onCallerAbort, { once: true });
      }

      let retryDelayMs;
      let headersReceived = false;

      try {
        const init = {
          method,
          headers,
          redirect: 'manual',
          signal: controller.signal,
        };
        if (bodyString !== '') {
          init.body = bodyString;
        }

        const response = await this.fetchImpl(url, init);
        headersReceived = true;

        // Immediate zero-retry redirect refusal (prevents credential leakage or SSRF via 3xx).
        if (response.status >= 300 && response.status < 400) {
          await cancelBodySafely(response);
          throw new PaymosError(
            `Paymos API returned a disallowed redirect response (HTTP ${response.status}).`,
            { status: 502, code: 'redirect_refused', title: 'Redirect Refused', secrets },
          );
        }

        if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers ? response.headers.get('retry-after') : null,
            this.clock(),
            this.maxRetryDelayMs,
          );
          await cancelBodySafely(response);
          const backoff = this.baseDelayMs * 2 ** attempt;
          attempt += 1;
          retryDelayMs = Math.min(Math.max(backoff, retryAfter ?? 0), this.maxRetryDelayMs);
        } else {
          let rawBuffer;
          try {
            rawBuffer = await readBoundedResponseBuffer(response, this.maxResponseBytes, secrets);
          } catch (readErr) {
            if (readErr instanceof PaymosError) {
              throw readErr;
            }
            throw new PaymosError('Failed while reading Paymos API response stream.', {
              status: 502,
              code: 'response_read_failed',
              cause: readErr,
              secrets,
            });
          }

          const rawText = rawBuffer.toString('utf8');
          if (!response.ok) {
            throw buildApiError(response.status, rawText, response.headers, secrets);
          }

          if (rawText.trim() === '') {
            return {};
          }

          const parsed = safeJsonParse(rawBuffer, {
            maxBytes: this.maxResponseBytes,
            maxDepth: PAYMOS_MAX_JSON_DEPTH,
            rejectPrototypeKeys: true,
          });

          if (!parsed.ok) {
            throw new PaymosError('Paymos API returned an invalid or unsafe JSON response.', {
              status: 502,
              code: 'invalid_response',
              title: 'Invalid API Response',
              secrets,
            });
          }

          return parsed.value;
        }
      } catch (caught) {
        if (caught instanceof PaymosError) {
          throw caught;
        }
        if (
          headersReceived ||
          (options.signal && options.signal.aborted) ||
          attempt >= maxRetries ||
          !SAFE_IDEMPOTENT_METHODS.has(method)
        ) {
          const isTimeout = controller.signal.aborted;
          throw new PaymosError(
            isTimeout
              ? `Paymos API request timed out after ${this.timeoutMs} ms.`
              : 'Network transport error while contacting Paymos API.',
            {
              status: isTimeout ? 504 : 502,
              code: isTimeout ? 'request_timeout' : 'transport_error',
              title: isTimeout ? 'Gateway Timeout' : 'Transport Error',
              cause: caught,
              secrets,
            },
          );
        }
        const backoff = this.baseDelayMs * 2 ** attempt;
        attempt += 1;
        retryDelayMs = Math.min(backoff, this.maxRetryDelayMs);
      } finally {
        clearTimeout(timeoutHandle);
        if (options.signal) {
          options.signal.removeEventListener('abort', onCallerAbort);
        }
      }

      if (retryDelayMs !== undefined) {
        try {
          await this.sleep(retryDelayMs, options.signal);
        } catch (sleepErr) {
          throw new PaymosError('Paymos API retry delay was aborted.', {
            status: 504,
            code: 'request_aborted',
            cause: sleepErr,
            secrets,
          });
        }
      }
    }
  }

  // ---- Invoice Operations (Payment Key) ----

  async createInvoice(input) {
    if (this.keyMode !== 'payment') {
      throw new PaymosConfigurationError(
        'Invoice operations require a Payment API key (pk_live_* or pk_test_*).',
        { status: 403, code: 'payment_key_required', secrets: this.#getSecrets() },
      );
    }
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('Invoice creation payload is required.', {
        code: 'validation',
      });
    }

    const projectId = validateIdentifier(input.project_id, 'project_id');
    const currency = validateCurrency(input.currency);
    const amount = validateAmountForCurrency(input.amount, currency, {
      allowZero: false,
      fieldName: 'amount',
    });

    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim() === '' ||
      CONTROL_CHAR_RE.test(input.external_order_id)
    ) {
      throw new PaymosConfigurationError('external_order_id must be a non-empty string.', {
        code: 'validation',
        field: 'external_order_id',
      });
    }
    const externalOrderId = input.external_order_id.trim();
    if (externalOrderId.length > 128) {
      throw new PaymosConfigurationError('external_order_id must be at most 128 characters.', {
        code: 'validation',
        field: 'external_order_id',
      });
    }
    if (externalOrderId.startsWith('wgt_')) {
      throw new PaymosConfigurationError(
        'external_order_id cannot start with "wgt_" (reserved for Paymos widgets).',
        { code: 'validation', field: 'external_order_id' },
      );
    }

    const payload = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null && String(input.network).trim() !== '') {
      if (isFiatCurrency(currency)) {
        throw new PaymosConfigurationError(
          `network cannot be set for fiat-priced currency "${currency}". Buyers select their crypto asset and network at checkout.`,
          { code: 'invalid_network', field: 'network' },
        );
      }
      if (isAcceptedCryptoAsset(currency)) {
        payload.network = validateDepositNetwork(String(input.network));
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null && input.customer_fee_percent !== '') {
      const pct = Number(input.customer_fee_percent);
      if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
        throw new PaymosConfigurationError(
          'customer_fee_percent must be a finite number between 0 and 100.',
          { code: 'validation', field: 'customer_fee_percent' },
        );
      }
      payload.customer_fee_percent = pct;
    }

    if (typeof input.client_id === 'string' && input.client_id.trim() !== '') {
      if (CONTROL_CHAR_RE.test(input.client_id)) {
        throw new PaymosConfigurationError('client_id must not contain control characters.', {
          code: 'validation',
          field: 'client_id',
        });
      }
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError('products must contain between 1 and 50 items.', {
            code: 'invalid_products',
            field: 'products',
          });
        }
        payload.products = input.products.map((item, idx) =>
          normalizeProductItem(item, currency, idx),
        );
      } else {
        throw new PaymosConfigurationError('products must be an array of 1 to 50 items or null.', {
          code: 'invalid_products',
          field: 'products',
        });
      }
    }

    const invoice = await this.request({
      method: 'POST',
      path: '/v1/invoices',
      body: payload,
    });
    return validateInvoiceResponse(invoice, this.#getSecrets());
  }

  async getInvoice(invoiceId) {
    if (this.keyMode !== 'payment') {
      throw new PaymosConfigurationError(
        'Invoice operations require a Payment API key (pk_live_* or pk_test_*).',
        { status: 403, code: 'payment_key_required', secrets: this.#getSecrets() },
      );
    }
    const id = validateIdentifier(invoiceId, 'invoice_id');
    const invoice = await this.request({
      method: 'GET',
      path: `/v1/invoices/${encodePathSegment(id)}`,
    });
    return validateInvoiceResponse(invoice, this.#getSecrets());
  }

  async listInvoices(params = {}) {
    if (this.keyMode !== 'payment') {
      throw new PaymosConfigurationError(
        'Invoice operations require a Payment API key (pk_live_* or pk_test_*).',
        { status: 403, code: 'payment_key_required', secrets: this.#getSecrets() },
      );
    }
    const query = {};
    if (typeof params.project_id === 'string' && params.project_id.trim() !== '') {
      query.project_id = params.project_id.trim();
    }
    if (params.status !== undefined && params.status !== null && params.status !== '') {
      const statuses = Array.isArray(params.status) ? params.status : [params.status];
      const cleaned = [];
      for (const s of statuses) {
        if (typeof s !== 'string' || !INVOICE_STATUS_SET.has(s.trim())) {
          throw new PaymosConfigurationError(
            `Unsupported invoice status filter "${String(s)}".`,
            { code: 'validation', field: 'status' },
          );
        }
        cleaned.push(s.trim());
      }
      if (cleaned.length > 0) {
        query.status = cleaned.length === 1 ? cleaned[0] : cleaned;
      }
    }
    if (typeof params.external_order_id === 'string' && params.external_order_id.trim() !== '') {
      query.external_order_id = params.external_order_id.trim();
    }
    if (params.created_from !== undefined && params.created_from !== null && params.created_from !== '') {
      const from = Number(params.created_from);
      if (!Number.isSafeInteger(from) || from < 0) {
        throw new PaymosConfigurationError('created_from must be a non-negative Unix timestamp.', {
          code: 'validation',
          field: 'created_from',
        });
      }
      query.created_from = from;
    }
    if (params.created_to !== undefined && params.created_to !== null && params.created_to !== '') {
      const to = Number(params.created_to);
      if (!Number.isSafeInteger(to) || to < 0) {
        throw new PaymosConfigurationError('created_to must be a non-negative Unix timestamp.', {
          code: 'validation',
          field: 'created_to',
        });
      }
      query.created_to = to;
    }
    if (params.limit !== undefined && params.limit !== null && params.limit !== '') {
      const limit = Number(params.limit);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
        throw new PaymosConfigurationError('limit must be an integer between 1 and 100.', {
          code: 'validation',
          field: 'limit',
        });
      }
      query.limit = limit;
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }

    return this.request({
      method: 'GET',
      path: '/v1/invoices',
      query,
    });
  }

  async cancelInvoice(invoiceId, reason) {
    if (this.keyMode !== 'payment') {
      throw new PaymosConfigurationError(
        'Invoice operations require a Payment API key (pk_live_* or pk_test_*).',
        { status: 403, code: 'payment_key_required', secrets: this.#getSecrets() },
      );
    }
    const id = validateIdentifier(invoiceId, 'invoice_id');
    if (
      typeof reason !== 'string' ||
      reason.trim().length === 0 ||
      reason.length > 500 ||
      CONTROL_CHAR_RE.test(reason)
    ) {
      throw new PaymosConfigurationError(
        'Cancellation reason is required and must be 1 to 500 characters without control characters.',
        { code: 'validation', field: 'reason' },
      );
    }
    const invoice = await this.request({
      method: 'POST',
      path: `/v1/invoices/${encodePathSegment(id)}/cancel`,
      body: { reason: reason.trim() },
    });
    return validateInvoiceResponse(invoice, this.#getSecrets());
  }

  async simulateInvoicePayment(invoiceId, stage) {
    // Strictly Sandbox-only: enforce locally BEFORE any network request.
    assertSandboxPaymentKey(this.#apiKey, this.environment, this.#getSecrets());

    const id = validateIdentifier(invoiceId, 'invoice_id');
    const normalizedStage = typeof stage === 'string' ? stage.trim() : '';
    if (!SIMULATE_STAGE_SET.has(normalizedStage)) {
      throw new PaymosConfigurationError(
        'simulate stage must be one of "paid", "overpaid", "underpay", "cancel", or "paid_late".',
        { code: 'validation', field: 'stage' },
      );
    }
    const invoice = await this.request({
      method: 'POST',
      path: `/v1/sandbox/invoices/${encodePathSegment(id)}/simulate-payment`,
      body: { stage: normalizedStage },
    });
    return validateInvoiceResponse(invoice, this.#getSecrets());
  }

  // ---- Balance Operations (Payout Key Only) ----

  async getBalances() {
    if (this.keyMode !== 'payout') {
      throw new PaymosConfigurationError(
        'Balances require a Payout API key (rk_live_* or rk_test_*). Payment keys (pk_*) are rejected locally.',
        { status: 403, code: 'payout_key_required', secrets: this.#getSecrets() },
      );
    }
    return this.request({
      method: 'GET',
      path: '/v1/balances',
    });
  }

  // ---- System Time (Unauthenticated) ----

  async getServerTime() {
    const data = await this.request({
      method: 'GET',
      path: '/v1/time',
      authenticated: false,
    });
    if (
      !data ||
      typeof data !== 'object' ||
      typeof data.server_time !== 'number' ||
      !Number.isSafeInteger(data.server_time) ||
      data.server_time < 0
    ) {
      throw new PaymosError('Paymos /v1/time response did not contain a valid server_time.', {
        status: 502,
        code: 'invalid_response',
        secrets: this.#getSecrets(),
      });
    }
    const localTime = Math.floor(this.clock() / 1000);
    const skewSeconds = data.server_time - localTime;
    return {
      server_time: data.server_time,
      local_time: localTime,
      skew_seconds: skewSeconds,
      abs_skew_seconds: Math.abs(skewSeconds),
      within_signing_window: Math.abs(skewSeconds) <= 300,
      server_iso: new Date(data.server_time * 1000).toISOString(),
    };
  }
}

module.exports = {
  PaymosClient,
};
