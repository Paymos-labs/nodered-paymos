import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_ORIGIN,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosClient,
  assertValidWebhookSignature,
  buildCanonicalQuery,
  buildStringToSign,
  constructWebhookEvent,
  isPaymosWebhookEventType,
  parseProblemDetails,
  parseWebhookPayload,
  sha256BodyHash,
  signRequestHeaders,
  verifyWebhookSignature,
} = require('../lib');

const contractPath = path.join(__dirname, 'fixtures', 'contract.json');
const contract = JSON.parse(fs.readFileSync(contractPath, 'utf8'));

function getByPath(obj, segments) {
  let cur = obj;
  for (const seg of segments) {
    if (cur === null || cur === undefined || typeof cur !== 'object') {
      return undefined;
    }
    cur = cur[seg];
  }
  return cur;
}

function signWebhook(secret, timestamp, rawBody) {
  const digest = createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestamp},v1=${digest}`;
}

describe('Paymos SDK Conformance Contract (20/20 vectors + wire contract)', () => {
  it('1/20: matches post_signing vector exactly', () => {
    const vec = contract.vectors.post_signing;
    expect(sha256BodyHash(vec.body)).toBe(vec.body_sha256);
    expect(vec.body_sha256).toBe(
      'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53',
    );

    const signed = signRequestHeaders({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(signed.signature).toBe('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
    expect(signed.signature).toBe(vec.signature);
    expect(signed.Authorization).toBe(vec.authorization);
    expect(signed['X-Request-Timestamp']).toBe(vec.timestamp);
  });

  it('2/20: matches post_empty_body_signing vector (empty string bodyHash, never sha256(""))', () => {
    const vec = contract.vectors.post_empty_body_signing;
    expect(sha256BodyHash('')).toBe('');
    expect(sha256BodyHash(Buffer.alloc(0))).toBe('');
    expect(sha256BodyHash(new Uint8Array(0))).toBe('');
    expect(vec.body_sha256).toBe('');

    const stringToSign = buildStringToSign(vec.timestamp, vec.method, vec.path, vec.query, vec.body);
    expect(stringToSign).toBe(
      '1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n',
    );

    const signed = signRequestHeaders({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(signed.signature).toBe('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');
    expect(signed.signature).toBe(vec.signature);
    expect(signed.Authorization).toBe(vec.authorization);
  });

  it('3/20: matches get_query_signing vector with sorted RFC 3986 keys and repeated values', () => {
    const vec = contract.vectors.get_query_signing;
    const query = buildCanonicalQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
      omittedUndefined: undefined,
      omittedNull: null,
    });
    expect(query).toBe(vec.query);
    expect(query).toBe('?limit=50&project_id=prj%2Fa&status=paid&status=paid_over');

    const signed = signRequestHeaders({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query,
      body: vec.body,
    });

    expect(signed.signature).toBe('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
    expect(signed.signature).toBe(vec.signature);
  });

  it('4/20: matches dual-v1 webhook rotation vector from contract.json', () => {
    const vec = contract.vectors.webhook;
    expect(vec.signature).toBe('8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b');

    expect(
      verifyWebhookSignature(vec.raw_body, vec.header, vec.secret, {
        nowSeconds: vec.now,
        toleranceSeconds: vec.tolerance_seconds,
      }),
    ).toBe(true);

    const { event, timestamp, matchedSecretSlot } = constructWebhookEvent(
      vec.raw_body,
      vec.header,
      vec.secret,
      {
        nowSeconds: vec.now,
        toleranceSeconds: vec.tolerance_seconds,
      },
    );

    expect(timestamp).toBe(vec.timestamp);
    expect(matchedSecretSlot).toBe('primary');
    expect(event.event_id).toBe('evt_123');
    expect(event.event_type).toBe('invoice.paid');
    expect(event.version).toBe(1);
    expect(event.occurred_at).toBe(1700000000);
    expect(event.data.invoice_id).toBe('inv_123');
  });

  it('5..20/20: verifies all 16 TON raw, friendly, v1, and v2 webhook vectors and nested expectations', () => {
    const { secret, now, vectors } = contract.vectors.ton_webhooks;
    expect(vectors).toHaveLength(16);

    for (const vec of vectors) {
      const verified = constructWebhookEvent(Buffer.from(vec.raw_body, 'utf8'), vec.header, secret, {
        nowSeconds: now,
        toleranceSeconds: 300,
      });

      expect(verified.event.event_id, vec.name).toBe(vec.event_id);
      expect(verified.event.event_type, vec.name).toBe(vec.event_type);
      expect(verified.event.version, vec.name).toBe(vec.version);

      for (const assertion of vec.expect) {
        expect(
          getByPath(verified.event.data, assertion.path),
          `${vec.name}:${assertion.path.join('.')}`,
        ).toEqual(assertion.value);
      }
    }
  });

  it('parses flat and multi ProblemDetails vectors from contract.json', () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    expect(flat.status).toBe(409);
    expect(flat.code).toBe('conflict');
    expect(flat.field).toBe('client_request_id');

    const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
    expect(multi.status).toBe(400);
    expect(multi.code).toBe('validation_failed');
    expect(multi.errors).toEqual([
      { code: 'field_required', field: 'address', message: 'Required.' },
    ]);
  });

  it('matches all 4 invoice product wire vectors from contract.json', async () => {
    const cases = [
      contract.vectors.invoices.create_single_product,
      contract.vectors.invoices.create_multi_product,
      contract.vectors.invoices.legacy_without_products,
      contract.vectors.invoices.null_products,
    ];

    for (const testCase of cases) {
      let capturedUrl;
      let capturedBody;
      const client = new PaymosClient({
        environment: 'sandbox',
        keyMode: 'payment',
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        clock: () => 1700000000 * 1000,
        fetch: async (url, init) => {
          capturedUrl = url;
          capturedBody = JSON.parse(init.body);
          return new Response(JSON.stringify(testCase.response), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        },
      });

      const res = await client.createInvoice(testCase.body);
      expect(capturedUrl).toBe(`${PAYMOS_API_ORIGIN}${testCase.path}`);
      expect(capturedBody).toEqual(testCase.body);
      expect(res.invoice_id).toBe(testCase.response.invoice_id);
      expect(res.payment_url).toBe(testCase.response.payment_url);
    }
  });

  it('omits null optional product description per products_wire contract', async () => {
    let capturedBody;
    const client = new PaymosClient({
      environment: 'sandbox',
      keyMode: 'payment',
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: async (_url, init) => {
        capturedBody = JSON.parse(init.body);
        return new Response(
          JSON.stringify({
            invoice_id: 'inv_omit_desc',
            status: 'awaiting_client',
            payment_url: 'https://checkout.paymos.io/invoice/inv_omit_desc',
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    await client.createInvoice({
      project_id: 'prj_1',
      amount: '15.00',
      currency: 'USD',
      external_order_id: 'order-omit-null-desc',
      products: [{ title: 'Addon', description: null, quantity: 1, unit_amount: '15.00' }],
    });

    expect(capturedBody.products).toEqual([{ title: 'Addon', quantity: 1, unit_amount: '15.00' }]);
    expect(Object.prototype.hasOwnProperty.call(capturedBody.products[0], 'description')).toBe(false);
  });

  it('pins canonical Paymos assets, networks, 45 fiat currencies, and 18 webhook events', () => {
    expect(PAYMOS_API_ORIGIN).toBe(contract.base_url);
    expect(PAYMOS_STABLECOINS).toEqual(['USDT', 'USDC', 'USD1', 'DAI']);
    expect(PAYMOS_GOLD_ASSETS).toEqual(['XAUT']);
    expect(PAYMOS_ACCEPTED_ASSETS).toEqual(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']);

    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain('NEAR');
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain('SUI');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('NEAR');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('SUI');

    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    const zeroDec = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 0).sort();
    const threeDec = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 3).sort();
    const twoDec = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_MINOR_UNITS[c] === 2);
    expect(zeroDec).toEqual(['CLP', 'JPY', 'KRW', 'VND']);
    expect(threeDec).toEqual(['BHD', 'KWD']);
    expect(twoDec).toHaveLength(39);

    expect(PAYMOS_WEBHOOK_EVENT_TYPES).toHaveLength(18);
    const secret = 'whsec_all_18_canonical';
    const ts = 1700000000;
    for (const eventType of PAYMOS_WEBHOOK_EVENT_TYPES) {
      expect(isPaymosWebhookEventType(eventType)).toBe(true);
      const raw = JSON.stringify({
        event_id: `evt_${eventType}`,
        event_type: eventType,
        version: 1,
        occurred_at: ts,
        data: { ok: true },
      });
      const sig = signWebhook(secret, ts, raw);
      const verified = constructWebhookEvent(raw, sig, secret, { nowSeconds: ts });
      expect(verified.event.event_type).toBe(eventType);
    }

    for (const protoKey of ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf']) {
      expect(isPaymosWebhookEventType(protoKey)).toBe(false);
      const raw = JSON.stringify({
        event_id: 'evt_bad',
        event_type: protoKey,
        version: 1,
        occurred_at: ts,
        data: {},
      });
      expect(() => parseWebhookPayload(raw)).toThrow();
      expect(() => parseWebhookPayload(raw, { allowUnknownEventTypes: true })).toThrow();
    }

    expect(() =>
      assertValidWebhookSignature(
        '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        signWebhook(secret, 1700000000, '{}'),
        secret,
        { nowSeconds: 1700000000, toleranceSeconds: 0 },
      ),
    ).toThrow(/positive integer/i);
  });
});
