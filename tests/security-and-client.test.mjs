import util from 'node:util';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { describe, expect, it, vi } from 'vitest';

const require = createRequire(import.meta.url);

const {
  PAYMOS_MAX_RESPONSE_BYTES,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  assertCanonicalApiOrigin,
  assertValidWebhookSignature,
  constructWebhookEvent,
  isAllowedPaymentUrl,
  parseWebhookPayload,
  parseWebhookSignatureHeader,
  redactSecrets,
  safeJsonParse,
  toSafeProblemDetails,
  validateAmountForCurrency,
} = require('../lib');

function makeSignedHeader(secret, timestamp, rawBody) {
  const sig = createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

describe('Security hardening, SSRF/redirect refusal, response caps & redaction', () => {
  it('locks API origin strictly to https://api.paymos.io (zero SSRF override)', () => {
    expect(assertCanonicalApiOrigin(undefined)).toBe('https://api.paymos.io');
    expect(assertCanonicalApiOrigin('https://api.paymos.io')).toBe('https://api.paymos.io');
    expect(assertCanonicalApiOrigin('https://api.paymos.io/')).toBe('https://api.paymos.io');

    const badOrigins = [
      'http://api.paymos.io',
      'https://evil.example',
      'http://127.0.0.1:8080',
      'http://169.254.169.254',
      'https://api.paymos.io:8443',
      'https://api.paymos.io/v1',
      'https://user:pass@api.paymos.io',
      'https://api.paymos.io.evil.example',
      'https://other.paymos.io',
    ];

    for (const origin of badOrigins) {
      expect(() => assertCanonicalApiOrigin(origin), origin).toThrow(PaymosConfigurationError);
      expect(
        () =>
          new PaymosClient({
            baseUrl: origin,
            environment: 'sandbox',
            keyMode: 'payment',
            apiKey: 'pk_test_key123',
            apiSecret: 'sk_test_secret123',
          }),
        origin,
      ).toThrow(PaymosConfigurationError);
    }
  });

  it('strictly validates payment_url on https://*.paymos.io', async () => {
    expect(isAllowedPaymentUrl('https://checkout.paymos.io/invoice/inv_123')).toBe(true);
    expect(isAllowedPaymentUrl('https://pay.paymos.io/i/inv_123')).toBe(true);

    const invalidUrls = [
      'http://checkout.paymos.io/invoice/inv_123',
      'https://paymos.io/docs/overview',
      'https://evil.example/invoice/inv_123',
      'https://checkout.paymos.io.evil.example/invoice/inv_123',
      'https://checkout.paymos.io:8443/invoice/inv_123',
      'https://user@checkout.paymos.io/invoice/inv_123',
      'https://checkout.paymos.io/invoice/inv_123?key=sk_live_secret123',
      'https://checkout.paymos.io/invoice/inv_123?key=%73%6b%5f%6c%69%76%65%5fsecret123',
      'https://checkout.paymos.io/invoice/inv_123/../../admin',
      'https://checkout.paymos.io/invoice/%2e%2e/admin',
      'https://checkout.paymos.io/invoice/inv_123\r\nX-Injected: 1',
      'javascript:alert(1)',
    ];

    for (const u of invalidUrls) {
      expect(isAllowedPaymentUrl(u), u).toBe(false);
    }

    const client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: async () =>
        new Response(
          JSON.stringify({
            invoice_id: 'inv_phish',
            status: 'awaiting_client',
            payment_url: 'https://phishing.example/invoice/inv_phish',
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-phish-1',
      }),
    ).rejects.toMatchObject({ code: 'invalid_payment_url', status: 502 });
  });

  it('refuses HTTP 3xx redirects immediately with redirect: "manual" and zero retries', async () => {
    for (const redirectStatus of [301, 302, 307, 308]) {
      const fetchMock = vi.fn(async (_url, init) => {
        expect(init.redirect).toBe('manual');
        return new Response('', {
          status: redirectStatus,
          headers: { Location: 'https://attacker.example/steal' },
        });
      });

      const client = new PaymosClient({
        environment: 'sandbox',
        keyMode: 'payment',
        apiKey: 'pk_test_key123',
        apiSecret: 'sk_test_secret123',
        maxRetries: 2,
        sleep: async () => undefined,
        fetch: fetchMock,
      });

      await expect(client.getInvoice('inv_redirect')).rejects.toMatchObject({
        code: 'redirect_refused',
        status: 502,
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    }
  });

  it('enforces 4 MiB response body cap on both Content-Length and chunked streams', async () => {
    let cancelled = false;
    const headerCapClient = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: async () => {
        const stream = new ReadableStream({
          cancel() {
            cancelled = true;
          },
          pull() {},
        });
        return new Response(stream, {
          status: 200,
          headers: { 'Content-Length': String(PAYMOS_MAX_RESPONSE_BYTES + 1) },
        });
      },
    });

    await expect(headerCapClient.getInvoice('inv_big_hdr')).rejects.toMatchObject({
      code: 'response_too_large',
      status: 502,
    });
    expect(cancelled).toBe(true);

    let streamCancelled = false;
    let chunksSent = 0;
    const chunk = new Uint8Array(1024 * 1024);
    const chunkedClient = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: async () => {
        const stream = new ReadableStream(
          {
            pull(controller) {
              chunksSent += 1;
              controller.enqueue(chunk);
            },
            cancel() {
              streamCancelled = true;
            },
          },
          { highWaterMark: 0 },
        );
        return new Response(stream, { status: 200 });
      },
    });

    await expect(chunkedClient.getInvoice('inv_big_stream')).rejects.toMatchObject({
      code: 'response_too_large',
      status: 502,
    });
    expect(streamCancelled).toBe(true);
    expect(chunksSent).toBe(5);

    // 3. Exact 4 MiB boundary passes; 4 MiB + 1 byte fails closed
    const prefix = '{"invoice_id":"inv_ok","status":"paid","pad":"';
    const suffix = '"}';
    const exactBody =
      prefix + 'a'.repeat(PAYMOS_MAX_RESPONSE_BYTES - prefix.length - suffix.length) + suffix;
    expect(Buffer.byteLength(exactBody, 'utf8')).toBe(PAYMOS_MAX_RESPONSE_BYTES);

    const boundaryOkClient = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: async () =>
        new Response(exactBody, { status: 200, headers: { 'Content-Type': 'application/json' } }),
    });
    const exactRes = await boundaryOkClient.getInvoice('inv_ok');
    expect(exactRes.invoice_id).toBe('inv_ok');

    const overByOne =
      prefix + 'a'.repeat(PAYMOS_MAX_RESPONSE_BYTES - prefix.length - suffix.length + 1) + suffix;
    expect(Buffer.byteLength(overByOne, 'utf8')).toBe(PAYMOS_MAX_RESPONSE_BYTES + 1);
    const boundaryFailClient = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: async () =>
        new Response(overByOne, { status: 200, headers: { 'Content-Type': 'application/json' } }),
    });
    await expect(boundaryFailClient.getInvoice('inv_over')).rejects.toMatchObject({
      code: 'response_too_large',
      status: 502,
    });
  });

  it('blocks path traversal and control-character smuggling in invoice identifiers', async () => {
    const fetchMock = vi.fn();
    const client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: fetchMock,
    });

    for (const badId of ['../balances', 'inv_1/cancel', 'inv_1?x=1', 'inv_1#frag', 'inv_1%2f..', '..']) {
      await expect(client.getInvoice(badId), badId).rejects.toBeInstanceOf(PaymosConfigurationError);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('enforces ISO 4217 minor units and crypto decimal precision strictly', () => {
    for (const c of ['JPY', 'KRW', 'VND', 'CLP']) {
      expect(validateAmountForCurrency('1000', c)).toBe('1000');
      expect(() => validateAmountForCurrency('1000.5', c)).toThrow(PaymosConfigurationError);
      expect(() => validateAmountForCurrency('1000.00', c)).toThrow(PaymosConfigurationError);
    }

    for (const c of ['BHD', 'KWD']) {
      expect(validateAmountForCurrency('12.345', c)).toBe('12.345');
      expect(() => validateAmountForCurrency('12.3456', c)).toThrow(PaymosConfigurationError);
    }

    for (const c of ['USD', 'EUR', 'GBP', 'BRL', 'AED']) {
      expect(validateAmountForCurrency('49.99', c)).toBe('49.99');
      expect(() => validateAmountForCurrency('49.999', c)).toThrow(PaymosConfigurationError);
    }

    for (const c of ['USDT', 'USDC', 'USD1', 'DAI']) {
      expect(validateAmountForCurrency('100.25', c)).toBe('100.25');
      expect(() => validateAmountForCurrency('100.251', c)).toThrow(PaymosConfigurationError);
    }

    expect(validateAmountForCurrency('0.123456', 'XAUT')).toBe('0.123456');
    expect(() => validateAmountForCurrency('0.1234567', 'XAUT')).toThrow(PaymosConfigurationError);

    for (const bad of ['0', '0.00', '-10.00', '010.00', '1e2', ' 10.00', '10.00 ', 'NaN']) {
      expect(() => validateAmountForCurrency(bad, 'USD'), bad).toThrow(PaymosConfigurationError);
    }
  });

  it('rejects network on fiat invoices and normalizes/validates crypto deposit networks', async () => {
    const fetchMock = vi.fn(async (_url, init) => {
      const body = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          invoice_id: 'inv_crypto',
          status: 'awaiting_client',
          payment_url: 'https://checkout.paymos.io/invoice/inv_crypto',
          order: body,
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      fetch: fetchMock,
    });

    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        network: 'TRC20',
        external_order_id: 'ord-fiat-net',
      }),
    ).rejects.toMatchObject({ code: 'invalid_network' });

    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USDT',
        network: 'TRON',
        external_order_id: 'ord-tron-bad',
      }),
    ).rejects.toThrow(/TRC20/);

    expect(fetchMock).not.toHaveBeenCalled();

    const created = await client.createInvoice({
      project_id: 'prj_1',
      amount: '0.123456',
      currency: 'XAUT',
      network: 'ERC20',
      external_order_id: 'ord-xaut-ok',
    });
    expect(created.order.network).toBe('ERC20');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('enforces safe retry contract (GET retries 5xx/transport; POST retries 429 only)', async () => {
    const sleepCalls = [];
    let getAttempts = 0;
    const getClient = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      maxRetries: 2,
      baseDelayMs: 50,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
      fetch: async () => {
        getAttempts += 1;
        if (getAttempts === 1) {
          throw new TypeError('temporary socket reset');
        }
        if (getAttempts === 2) {
          return new Response('unavailable', { status: 503 });
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    const listRes = await getClient.listInvoices({ limit: 10 });
    expect(listRes.items).toEqual([]);
    expect(getAttempts).toBe(3);
    expect(sleepCalls).toEqual([50, 100]);

    let post500Attempts = 0;
    const post500Client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      maxRetries: 2,
      sleep: async () => undefined,
      fetch: async () => {
        post500Attempts += 1;
        return new Response(
          JSON.stringify({ title: 'Internal Error', status: 500, detail: 'Oops', code: 'server' }),
          { status: 500, headers: { 'Content-Type': 'application/problem+json' } },
        );
      },
    });

    await expect(post500Client.cancelInvoice('inv_1', 'expired')).rejects.toBeInstanceOf(
      PaymosApiError,
    );
    expect(post500Attempts).toBe(1);

    const post429Sleeps = [];
    let post429Attempts = 0;
    const post429Client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key123',
      apiSecret: 'sk_test_secret123',
      maxRetries: 1,
      baseDelayMs: 100,
      sleep: async (ms) => {
        post429Sleeps.push(ms);
      },
      fetch: async () => {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return new Response('rate limited', {
            status: 429,
            headers: { 'Retry-After': '2' },
          });
        }
        return new Response(
          JSON.stringify({
            invoice_id: 'inv_1',
            status: 'cancelled',
            payment_url: 'https://checkout.paymos.io/invoice/inv_1',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const cancelled = await post429Client.cancelInvoice('inv_1', 'duplicate');
    expect(cancelled.status).toBe('cancelled');
    expect(post429Attempts).toBe(2);
    expect(post429Sleeps).toEqual([2000]);
  });

  it('redacts secrets in verbatim, URL-encoded, Unicode-escaped, and ProblemDetails outputs', async () => {
    const apiSecret = 'sk_live_SuperSecret/Value+42=';
    const whSecret = 'whsec_RotateMe98765';
    const raw = [
      `direct=${apiSecret}`,
      `url=${encodeURIComponent(apiSecret)}`,
      `unicode=\\u0073k_live_SuperSecret\\/Value+42=`,
      `auth=HMAC-SHA256 pk_live_abc123:dGVzdHNpZw==`,
      `wh=${whSecret}`,
      `ansi=\\u001b[31m${apiSecret}`,
    ].join(' ');

    const redacted = redactSecrets(raw, [apiSecret, whSecret]);
    expect(redacted).not.toContain('SuperSecret');
    expect(redacted).not.toContain('RotateMe98765');
    expect(redacted).not.toContain('dGVzdHNpZw==');
    expect(redacted).not.toContain('\u001b');

    const unknownErr = new Error(`ECONNREFUSED with sk_live_topsecret_leak_999`);
    const safeProblem = toSafeProblemDetails(unknownErr, ['sk_live_topsecret_leak_999']);
    expect(safeProblem.status).toBe(500);
    expect(safeProblem.code).toBe('internal_error');
    expect(safeProblem.type).toBe('https://paymos.io/docs/errors/codes#internal_error');
    expect(JSON.stringify(safeProblem)).not.toContain('ECONNREFUSED');
    expect(JSON.stringify(safeProblem)).not.toContain('topsecret_leak');

    const client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_visible_key_never',
      apiSecret: 'sk_test_hidden_secret_never',
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: 'about:blank',
            title: 'Unauthorized',
            status: 401,
            detail: 'Invalid key pk_test_visible_key_never with sk_test_hidden_secret_never',
            code: 'authentication',
          }),
          {
            status: 401,
            headers: {
              'Content-Type': 'application/problem+json',
              Authorization: 'HMAC-SHA256 pk_test_visible_key_never:secretSig',
            },
          },
        ),
    });

    expect(JSON.stringify(client)).not.toContain('sk_test_hidden_secret_never');
    expect(JSON.stringify(client)).not.toContain('pk_test_visible_key_never');
    expect(util.inspect(client)).not.toContain('sk_test_hidden_secret_never');

    try {
      await client.getInvoice('inv_401');
      expect.unreachable('Should throw PaymosApiError');
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      expect(err.message).not.toContain('sk_test_hidden_secret_never');
      expect(err.message).not.toContain('pk_test_visible_key_never');
      expect(err.headers.get('authorization')).toBe('[REDACTED]');
      expect(err.toProblemDetails().detail).not.toContain('sk_test_hidden_secret_never');
    }
  });

  it('blocks prototype pollution and excessive JSON nesting depth fail-closed', () => {
    const deep = '['.repeat(5000) + ']'.repeat(5000);
    expect(safeJsonParse(deep)).toEqual({ ok: false, reason: 'max_depth_exceeded' });

    const deepObj = '{"a":'.repeat(40) + '1' + '}'.repeat(40);
    expect(safeJsonParse(deepObj, { maxDepth: 32 })).toEqual({
      ok: false,
      reason: 'max_depth_exceeded',
    });

    const protoPayload =
      '{"event_id":"evt_pollute","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"polluted":true}}}';
    expect(() => parseWebhookPayload(protoPayload)).toThrow(/prototype/i);
    expect(({}).polluted).toBeUndefined();

    const ctorPayload =
      '{"event_id":"evt_ctor","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"nested":{"constructor":{"prototype":{"pwned":1}}}}}';
    expect(() => parseWebhookPayload(ctorPayload)).toThrow(/prototype/i);
    expect(({}).pwned).toBeUndefined();
  });

  it('strictly enforces webhook signature format, rotation secrets, and fail-closed replay tolerance', () => {
    const primary = 'whsec_primary_key_1';
    const secondary = 'whsec_secondary_key_2';
    const raw =
      '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';

    const lowerHeader = makeSignedHeader(primary, 1700000000, raw);
    const upperHeader = lowerHeader.replace(/v1=([0-9a-f]{64})/, (_, h) => `v1=${h.toUpperCase()}`);
    expect(parseWebhookSignatureHeader(upperHeader)).toBeNull();
    expect(() =>
      assertValidWebhookSignature(raw, upperHeader, primary, { nowSeconds: 1700000000 }),
    ).toThrow(/malformed/i);

    const secHeader = makeSignedHeader(secondary, 1700000000, raw);
    const resPrimary = constructWebhookEvent(raw, lowerHeader, [primary, secondary], {
      nowSeconds: 1700000000,
    });
    expect(resPrimary.matchedSecretSlot).toBe('primary');

    const resSecondary = constructWebhookEvent(raw, secHeader, [primary, secondary], {
      nowSeconds: 1700000000,
    });
    expect(resSecondary.matchedSecretSlot).toBe('secondary');

    for (const badTol of [0, -1, -300, Number.NaN, Number.POSITIVE_INFINITY, 1.5, '300']) {
      expect(
        () =>
          assertValidWebhookSignature(raw, lowerHeader, primary, {
            nowSeconds: 1700000000,
            toleranceSeconds: badTol,
          }),
        String(badTol),
      ).toThrow(PaymosError);
    }

    expect(() =>
      assertValidWebhookSignature(raw, lowerHeader, primary, {
        nowSeconds: 1700000301,
        toleranceSeconds: 300,
      }),
    ).toThrow(/replay/i);
    expect(() =>
      assertValidWebhookSignature(raw, lowerHeader, primary, {
        nowSeconds: 1699999699,
        toleranceSeconds: 300,
      }),
    ).toThrow(/replay/i);
  });
});
