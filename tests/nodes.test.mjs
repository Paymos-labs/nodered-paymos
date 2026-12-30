import fs from 'node:fs';
import path from 'node:path';
import util from 'node:util';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const registerConfig = require('../nodes/paymos-config');
const registerInvoice = require('../nodes/paymos-invoice');
const registerBalance = require('../nodes/paymos-balance');
const registerWebhook = require('../nodes/paymos-webhook');

function createMockRed() {
  const registeredTypes = new Map();
  const nodeInstances = new Map();

  const RED = {
    nodes: {
      registerType(typeName, Constructor, opts) {
        registeredTypes.set(typeName, { Constructor, opts: opts || {} });
      },
      createNode(node, config) {
        node.id = config.id || `node_${Math.random().toString(36).slice(2, 8)}`;
        node.type = config.type;
        node._handlers = new Map();
        node._statuses = [];
        node._sent = [];
        node._errors = [];
        node.on = (event, fn) => {
          node._handlers.set(event, fn);
        };
        node.status = (s) => {
          node._statuses.push(s);
        };
        node.send = (msg) => {
          node._sent.push(msg);
        };
        node.error = (err, msg) => {
          node._errors.push({ err, msg });
        };
      },
      getNode(id) {
        return nodeInstances.get(id) || null;
      },
    },
    _registeredTypes: registeredTypes,
    _instantiate(typeName, config, credentials) {
      const entry = registeredTypes.get(typeName);
      if (!entry) {
        throw new Error(`Node type "${typeName}" not registered`);
      }
      const instance = Object.create(entry.Constructor.prototype);
      if (credentials) {
        instance.credentials = { ...credentials };
      }
      entry.Constructor.call(instance, { ...config, type: typeName });
      nodeInstances.set(instance.id, instance);
      return instance;
    },
    async _trigger(node, msg) {
      const handler = node._handlers.get('input');
      if (!handler) {
        throw new Error('Node has no input handler');
      }
      const sent = [];
      let doneErr;
      let doneCalled = false;
      const donePromise = new Promise((resolve) => {
        const done = (err) => {
          doneCalled = true;
          doneErr = err;
          resolve();
        };
        const send = (out) => {
          sent.push(out);
        };
        Promise.resolve(handler(msg, send, done)).catch((err) => {
          doneCalled = true;
          doneErr = err;
          resolve();
        });
      });
      await donePromise;
      return { sent, doneErr, doneCalled };
    },
  };

  registerConfig(RED);
  registerInvoice(RED);
  registerBalance(RED);
  registerWebhook(RED);

  return RED;
}

function signWebhookHeader(secret, timestamp, rawBody) {
  const sig = createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('Node-RED nodes registration, HTML templates, and runtime execution', () => {
  it('registers all 4 nodes with encrypted credentials schema and valid HTML/SVG assets', () => {
    const RED = createMockRed();
    expect(Array.from(RED._registeredTypes.keys()).sort()).toEqual([
      'paymos-balance',
      'paymos-config',
      'paymos-invoice',
      'paymos-webhook',
    ]);

    const configEntry = RED._registeredTypes.get('paymos-config');
    expect(configEntry.opts.credentials).toEqual({
      apiKey: { type: 'text' },
      apiSecret: { type: 'password' },
      payoutApiKey: { type: 'text' },
      payoutApiSecret: { type: 'password' },
      webhookSecret: { type: 'password' },
      webhookSecretSecondary: { type: 'password' },
    });

    const nodesDir = path.join(__dirname, '..', 'nodes');
    for (const nodeName of ['paymos-config', 'paymos-invoice', 'paymos-balance', 'paymos-webhook']) {
      const htmlPath = path.join(nodesDir, `${nodeName}.html`);
      expect(fs.existsSync(htmlPath), htmlPath).toBe(true);
      const html = fs.readFileSync(htmlPath, 'utf8');
      expect(html).toContain(`RED.nodes.registerType('${nodeName}'`);
      expect(html).toContain(`data-template-name="${nodeName}"`);
      expect(html).toContain(`data-help-name="${nodeName}"`);
    }

    const svgPath = path.join(nodesDir, 'icons', 'paymos.svg');
    expect(fs.existsSync(svgPath)).toBe(true);
    const svg = fs.readFileSync(svgPath, 'utf8');
    expect(svg).toContain('<svg');
  });

  it('paymos-config locks API origin and protects secrets from serialization', () => {
    const RED = createMockRed();
    const cfg = RED._instantiate(
      'paymos-config',
      { id: 'cfg1', name: 'Sandbox', environment: 'sandbox', defaultProjectId: 'prj_1' },
      {
        apiKey: 'pk_test_abc123',
        apiSecret: 'sk_test_secret_xyz',
        payoutApiKey: 'rk_test_payout123',
        payoutApiSecret: 'sk_test_payout_secret',
        webhookSecret: 'whsec_primary_123',
      },
    );

    expect(cfg.apiOrigin).toBe('https://api.paymos.io');
    expect(JSON.stringify(cfg)).not.toContain('sk_test_secret_xyz');
    expect(JSON.stringify(cfg)).not.toContain('whsec_primary_123');
    expect(util.inspect(cfg)).not.toContain('sk_test_payout_secret');

    const tampered = RED._instantiate(
      'paymos-config',
      { id: 'cfg_bad', environment: 'sandbox', baseUrl: 'https://evil.example' },
      { apiKey: 'pk_test_abc123', apiSecret: 'sk_test_secret_xyz' },
    );
    expect(() => tampered.getPaymentClient()).toThrow(/https:\/\/api\.paymos\.io/);
    expect(() => tampered.getPublicClient()).toThrow(/https:\/\/api\.paymos\.io/);
  });

  it('paymos-invoice executes create, get, list, cancel, and sandbox simulate cleanly', async () => {
    const RED = createMockRed();
    RED._instantiate(
      'paymos-config',
      {
        id: 'cfg_sb',
        environment: 'sandbox',
        defaultProjectId: 'prj_default',
        defaultCurrency: 'USD',
      },
      { apiKey: 'pk_test_key123', apiSecret: 'sk_test_secret123' },
    );

    const calls = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url, init) => {
        calls.push({ url, method: init.method, headers: init.headers, body: init.body });
        if (url === 'https://api.paymos.io/v1/invoices' && init.method === 'POST') {
          return new Response(
            JSON.stringify({
              invoice_id: 'inv_101',
              status: 'awaiting_client',
              payment_url: 'https://checkout.paymos.io/invoice/inv_101',
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.paymos.io/v1/invoices/inv_101' && init.method === 'GET') {
          return new Response(
            JSON.stringify({
              invoice_id: 'inv_101',
              status: 'paid',
              payment_url: 'https://checkout.paymos.io/invoice/inv_101',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.startsWith('https://api.paymos.io/v1/invoices?')) {
          return new Response(
            JSON.stringify({ items: [{ invoice_id: 'inv_101', status: 'paid' }], next_cursor: null }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.paymos.io/v1/invoices/inv_101/cancel') {
          return new Response(
            JSON.stringify({
              invoice_id: 'inv_101',
              status: 'cancelled',
              payment_url: 'https://checkout.paymos.io/invoice/inv_101',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.paymos.io/v1/sandbox/invoices/inv_101/simulate-payment') {
          return new Response(
            JSON.stringify({
              invoice_id: 'inv_101',
              status: 'paid',
              payment_url: 'https://checkout.paymos.io/invoice/inv_101',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      }),
    );

    const createNode = RED._instantiate('paymos-invoice', {
      id: 'inv_create',
      config: 'cfg_sb',
      operation: 'create',
    });
    const rCreate = await RED._trigger(createNode, {
      payload: { amount: '19.95', external_order_id: 'ord-create-1' },
    });
    expect(rCreate.doneErr).toBeUndefined();
    expect(rCreate.sent[0].payload.invoice_id).toBe('inv_101');
    expect(rCreate.sent[0].paymos.paymentUrl).toBe('https://checkout.paymos.io/invoice/inv_101');
    expect(calls[0].headers.get('Authorization')).toMatch(/^HMAC-SHA256 pk_test_key123:/);
    expect(calls[0].headers.get('X-Request-Timestamp')).toMatch(/^\d+$/);

    const getNode = RED._instantiate('paymos-invoice', {
      id: 'inv_get',
      config: 'cfg_sb',
      operation: 'get',
    });
    const rGet = await RED._trigger(getNode, { payload: 'inv_101' });
    expect(rGet.doneErr).toBeUndefined();
    expect(rGet.sent[0].payload.status).toBe('paid');

    const listNode = RED._instantiate('paymos-invoice', {
      id: 'inv_list',
      config: 'cfg_sb',
      operation: 'list',
    });
    const rList = await RED._trigger(listNode, {
      payload: { status: ['paid_over', 'paid'], limit: 25 },
    });
    expect(rList.doneErr).toBeUndefined();
    expect(rList.sent[0].payload.items).toHaveLength(1);
    expect(calls[2].url).toBe(
      'https://api.paymos.io/v1/invoices?limit=25&project_id=prj_default&status=paid&status=paid_over',
    );

    const cancelNode = RED._instantiate('paymos-invoice', {
      id: 'inv_cancel',
      config: 'cfg_sb',
      operation: 'cancel',
    });
    const rCancel = await RED._trigger(cancelNode, {
      payload: { invoice_id: 'inv_101', reason: 'Buyer requested cancel' },
    });
    expect(rCancel.doneErr).toBeUndefined();
    expect(rCancel.sent[0].payload.status).toBe('cancelled');

    const simNode = RED._instantiate('paymos-invoice', {
      id: 'inv_sim',
      config: 'cfg_sb',
      operation: 'simulate',
    });
    const rSim = await RED._trigger(simNode, {
      payload: { invoice_id: 'inv_101', stage: 'paid' },
    });
    expect(rSim.doneErr).toBeUndefined();
    expect(rSim.sent[0].payload.status).toBe('paid');
  });

  it('paymos-invoice blocks simulate locally for Live and Payout keys with zero network calls', async () => {
    const RED = createMockRed();
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_live', environment: 'live' },
      { apiKey: 'pk_live_prodkey123', apiSecret: 'sk_live_prodsecret123' },
    );

    const liveSimNode = RED._instantiate('paymos-invoice', {
      id: 'inv_sim_live',
      config: 'cfg_live',
      operation: 'simulate',
    });

    const msg = { payload: { invoice_id: 'inv_1', stage: 'paid' } };
    const res = await RED._trigger(liveSimNode, msg);
    expect(res.doneErr).toBeDefined();
    expect(msg.paymosError.status).toBe(403);
    expect(msg.paymosError.code).toBe('sandbox_only_operation');
    expect(JSON.stringify(msg.paymosError)).not.toContain('sk_live_prodsecret123');
    expect(fetchMock).not.toHaveBeenCalled();

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_wrong_key', environment: 'sandbox' },
      { apiKey: 'rk_test_payout123', apiSecret: 'sk_test_payoutsecret' },
    );
    const payoutSimNode = RED._instantiate('paymos-invoice', {
      id: 'inv_sim_payout',
      config: 'cfg_wrong_key',
      operation: 'simulate',
    });
    const msg2 = { payload: { invoice_id: 'inv_1', stage: 'paid' } };
    const res2 = await RED._trigger(payoutSimNode, msg2);
    expect(res2.doneErr).toBeDefined();
    expect(msg2.paymosError.status).toBe(403);
    expect(msg2.paymosError.code).toBe('payment_key_required');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('paymos-balance enforces Payout key (rk_*) locally for balances and supports unauthenticated GET /v1/time', async () => {
    const RED = createMockRed();
    vi.useFakeTimers();
    vi.setSystemTime(1700000000 * 1000);

    const fetchMock = vi.fn(async (url, init) => {
      if (url === 'https://api.paymos.io/v1/balances') {
        expect(init.headers.get('Authorization')).toMatch(/^HMAC-SHA256 rk_test_payout123:/);
        return new Response(
          JSON.stringify([
            { currency: 'USDT', available: '1250.50' },
            { currency: 'XAUT', available: '0.250000' },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://api.paymos.io/v1/time') {
        expect(init.headers.get('Authorization')).toBeNull();
        expect(init.headers.get('X-Request-Timestamp')).toBeNull();
        return new Response(JSON.stringify({ server_time: 1700000003 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_pk_only', environment: 'sandbox' },
      {
        apiKey: 'pk_test_only123',
        apiSecret: 'sk_test_only123',
        payoutApiKey: 'pk_test_only123',
        payoutApiSecret: 'sk_test_only123',
      },
    );
    const badBalNode = RED._instantiate('paymos-balance', {
      id: 'bal_bad',
      config: 'cfg_pk_only',
      operation: 'balances',
    });
    const badMsg = {};
    const badRes = await RED._trigger(badBalNode, badMsg);
    expect(badRes.doneErr).toBeDefined();
    expect(badMsg.paymosError.status).toBe(403);
    expect(badMsg.paymosError.code).toBe('payout_key_required');
    expect(fetchMock).not.toHaveBeenCalled();

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_rk', environment: 'sandbox' },
      { payoutApiKey: 'rk_test_payout123', payoutApiSecret: 'sk_test_payout_sec' },
    );
    const okBalNode = RED._instantiate('paymos-balance', {
      id: 'bal_ok',
      config: 'cfg_rk',
      operation: 'balances',
    });
    const okRes = await RED._trigger(okBalNode, {});
    expect(okRes.doneErr).toBeUndefined();
    expect(okRes.sent[0].payload).toHaveLength(2);
    expect(okRes.sent[0].paymos).toEqual({
      operation: 'balances',
      environment: 'sandbox',
      count: 2,
    });

    const timeNode = RED._instantiate('paymos-balance', {
      id: 'bal_time',
      operation: 'time',
    });
    const timeRes = await RED._trigger(timeNode, {});
    expect(timeRes.doneErr).toBeUndefined();
    expect(timeRes.sent[0].payload).toEqual({
      server_time: 1700000003,
      local_time: 1700000000,
      skew_seconds: 3,
      abs_skew_seconds: 3,
      within_signing_window: true,
      server_iso: new Date(1700000003 * 1000).toISOString(),
    });
  });

  it('paymos-webhook verifies 100% offline with dual outputs, secret rotation, raw body guard & RFC 9457 ProblemDetails', async () => {
    const RED = createMockRed();
    vi.useFakeTimers();
    vi.setSystemTime(1700000000 * 1000);

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const primary = 'whsec_primary_nodered_1';
    const secondary = 'whsec_secondary_nodered_2';

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_wh', environment: 'live' },
      { webhookSecret: primary, webhookSecretSecondary: secondary },
    );

    const whNode = RED._instantiate('paymos-webhook', {
      id: 'wh_1',
      config: 'cfg_wh',
      toleranceSeconds: '300',
    });

    const rawBody =
      '{"event_id":"evt_nr_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_nr_1","status":"paid","is_test":false}}';
    const mockResObj = { _marker: 'express-res' };

    const resValid = await RED._trigger(whNode, {
      req: {
        headers: { 'x-webhook-signature': signWebhookHeader(secondary, 1700000000, rawBody) },
        rawBody: Buffer.from(rawBody, 'utf8'),
      },
      res: mockResObj,
      payload: { parsedByExpress: true },
    });

    expect(resValid.doneErr).toBeUndefined();
    const [validOut, invalidOut] = resValid.sent[0];
    expect(invalidOut).toBeNull();
    expect(validOut.res).toBe(mockResObj);
    expect(validOut.topic).toBe('invoice.paid');
    expect(validOut.statusCode).toBe(200);
    expect(validOut.payload.event_id).toBe('evt_nr_1');
    expect(validOut.paymos.verified).toBe(true);
    expect(validOut.paymos.matchedSecretSlot).toBe('secondary');

    const resParsedObj = await RED._trigger(whNode, {
      req: {
        headers: { 'x-webhook-signature': signWebhookHeader(primary, 1700000000, rawBody) },
      },
      res: mockResObj,
      payload: JSON.parse(rawBody),
    });

    const [v2, inv2] = resParsedObj.sent[0];
    expect(v2).toBeNull();
    expect(inv2.res).toBe(mockResObj);
    expect(inv2.statusCode).toBe(400);
    expect(inv2.headers['Content-Type']).toBe('application/problem+json; charset=utf-8');
    expect(inv2.headers['X-Content-Type-Options']).toBe('nosniff');
    expect(inv2.headers['Cache-Control']).toBe('no-store');
    expect(inv2.payload.type).toBe('https://paymos.io/docs/errors/codes#raw_body_required');
    expect(inv2.payload.code).toBe('raw_body_required');
    expect(inv2.payload.status).toBe(400);
    expect(JSON.stringify(inv2.payload)).not.toContain(primary);

    const resBadSig = await RED._trigger(whNode, {
      headers: { 'X-Webhook-Signature': `t=1700000000,v1=${'0'.repeat(64)}` },
      payload: rawBody,
    });
    const [v3, inv3] = resBadSig.sent[0];
    expect(v3).toBeNull();
    expect(inv3.statusCode).toBe(401);
    expect(inv3.payload.code).toBe('signature_mismatch');
    expect(inv3.payload.type).toBe('https://paymos.io/docs/errors/codes#signature_mismatch');
    expect(JSON.stringify(inv3.payload)).not.toContain(primary);
    expect(JSON.stringify(inv3.payload)).not.toContain(secondary);

    for (const badTol of [0, -5, '0', 'NaN', 'abc']) {
      const badTolNode = RED._instantiate('paymos-webhook', {
        id: `wh_bad_${String(badTol)}`,
        config: 'cfg_wh',
        toleranceSeconds: badTol,
      });
      const rBadTol = await RED._trigger(badTolNode, {
        headers: { 'X-Webhook-Signature': signWebhookHeader(primary, 1700000000, rawBody) },
        payload: rawBody,
      });
      const [vt, invt] = rBadTol.sent[0];
      expect(vt).toBeNull();
      expect(invt.statusCode).toBe(500);
      expect(invt.payload.code).toBe('invalid_options');
    }

    const pollutedBody =
      '{"event_id":"evt_p","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"hacked":true}}}';
    const rPollute = await RED._trigger(whNode, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(primary, 1700000000, pollutedBody) },
      payload: pollutedBody,
    });
    const [vp, invp] = rPollute.sent[0];
    expect(vp).toBeNull();
    expect(invp.statusCode).toBe(400);
    expect(invp.payload.code).toBe('invalid_payload');
    expect(({}).hacked).toBeUndefined();

    // Duplicate X-Webhook-Signature array header or non-canonical header name fails closed
    const validSig = signWebhookHeader(primary, 1700000000, rawBody);
    const rDupHeader = await RED._trigger(whNode, {
      req: { headers: { 'x-webhook-signature': [validSig, validSig] }, rawBody },
      payload: rawBody,
    });
    expect(rDupHeader.sent[0][0]).toBeNull();
    expect(rDupHeader.sent[0][1].statusCode).toBe(401);
    expect(rDupHeader.sent[0][1].payload.code).toBe('invalid_header');

    const rWrongHeader = await RED._trigger(whNode, {
      headers: { 'X-Custom-Signature': validSig },
      payload: rawBody,
    });
    expect(rWrongHeader.sent[0][0]).toBeNull();
    expect(rWrongHeader.sent[0][1].statusCode).toBe(401);
    expect(rWrongHeader.sent[0][1].payload.code).toBe('invalid_header');

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('paymos-webhook enforces R9-A4-02 environment parity (whsec_live_/whsec_test_ and strict boolean data.is_test) with HTTP 403 on output 2', async () => {
    const RED = createMockRed();
    vi.useFakeTimers();
    vi.setSystemTime(1700000000 * 1000);

    const liveSecret = 'whsec_live_nodered_prod_1';
    const testSecret = 'whsec_test_nodered_sb_1';

    const liveCfg = RED._instantiate(
      'paymos-config',
      { id: 'cfg_env_live', environment: 'live' },
      { webhookSecret: liveSecret },
    );
    expect(liveCfg.getValidatedWebhookEnvironment()).toBe('live');

    const sbCfg = RED._instantiate(
      'paymos-config',
      { id: 'cfg_env_sb', environment: 'sandbox' },
      { webhookSecret: testSecret },
    );
    expect(sbCfg.getValidatedWebhookEnvironment()).toBe('sandbox');

    const whLive = RED._instantiate('paymos-webhook', { id: 'wh_env_live', config: 'cfg_env_live' });
    const whSb = RED._instantiate('paymos-webhook', { id: 'wh_env_sb', config: 'cfg_env_sb' });

    // 1. Sandbox event (is_test: true) against Live config -> output 2, HTTP 403 environment_mismatch
    const sandboxPayload =
      '{"event_id":"evt_sb_in_live","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":true}}';
    const rSbInLive = await RED._trigger(whLive, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(liveSecret, 1700000000, sandboxPayload) },
      payload: sandboxPayload,
    });
    expect(rSbInLive.sent[0][0]).toBeNull();
    expect(rSbInLive.sent[0][1].statusCode).toBe(403);
    expect(rSbInLive.sent[0][1].payload.code).toBe('environment_mismatch');
    expect(rSbInLive.sent[0][1].payload.type).toBe(
      'https://paymos.io/docs/errors/codes#environment_mismatch',
    );
    expect(rSbInLive.sent[0][1].paymos).toEqual({
      verified: false,
      code: 'environment_mismatch',
      status: 403,
    });
    expect(JSON.stringify(rSbInLive.sent[0][1].payload)).not.toContain(liveSecret);

    // 2. Live event (is_test: false) against Sandbox config -> output 2, HTTP 403 environment_mismatch
    const livePayload =
      '{"event_id":"evt_live_in_sb","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2","status":"paid","is_test":false}}';
    const rLiveInSb = await RED._trigger(whSb, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(testSecret, 1700000000, livePayload) },
      payload: livePayload,
    });
    expect(rLiveInSb.sent[0][0]).toBeNull();
    expect(rLiveInSb.sent[0][1].statusCode).toBe(403);
    expect(rLiveInSb.sent[0][1].payload.code).toBe('environment_mismatch');

    // 3. Missing or non-boolean data.is_test -> output 2, HTTP 403 environment_mismatch
    for (const badData of [
      { invoice_id: 'inv_missing' },
      { invoice_id: 'inv_str_false', is_test: 'false' },
      { invoice_id: 'inv_zero', is_test: 0 },
      { invoice_id: 'inv_one', is_test: 1 },
      { invoice_id: 'inv_null', is_test: null },
      { invoice_id: 'inv_str_true', is_test: 'true' },
    ]) {
      const badRaw = JSON.stringify({
        event_id: 'evt_bad_is_test',
        event_type: 'invoice.paid',
        version: 1,
        occurred_at: 1700000000,
        data: badData,
      });
      const resBad = await RED._trigger(whLive, {
        headers: { 'X-Webhook-Signature': signWebhookHeader(liveSecret, 1700000000, badRaw) },
        payload: badRaw,
      });
      expect(resBad.sent[0][0]).toBeNull();
      expect(resBad.sent[0][1].statusCode).toBe(403);
      expect(resBad.sent[0][1].payload.code).toBe('environment_mismatch');
    }

    // 4. Explicit whsec_test_* secret on Live config (primary or secondary) and whsec_live_* on Sandbox config -> HTTP 403
    const cfgLiveWithTestPrimary = RED._instantiate(
      'paymos-config',
      { id: 'cfg_bad_wh_1', environment: 'live' },
      { webhookSecret: testSecret },
    );
    expect(() => cfgLiveWithTestPrimary.getValidatedWebhookEnvironment()).toThrow(
      /does not match configured environment/i,
    );
    const whBad1 = RED._instantiate('paymos-webhook', { id: 'wh_bad_1', config: 'cfg_bad_wh_1' });
    const rBad1 = await RED._trigger(whBad1, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(testSecret, 1700000000, livePayload) },
      payload: livePayload,
    });
    expect(rBad1.sent[0][0]).toBeNull();
    expect(rBad1.sent[0][1].statusCode).toBe(403);
    expect(rBad1.sent[0][1].payload.code).toBe('environment_mismatch');
    expect(JSON.stringify(rBad1.sent[0][1].payload)).not.toContain(testSecret);

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_bad_wh_2', environment: 'live' },
      { webhookSecret: liveSecret, webhookSecretSecondary: testSecret },
    );
    const whBad2 = RED._instantiate('paymos-webhook', { id: 'wh_bad_2', config: 'cfg_bad_wh_2' });
    const rBad2 = await RED._trigger(whBad2, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(liveSecret, 1700000000, livePayload) },
      payload: livePayload,
    });
    expect(rBad2.sent[0][0]).toBeNull();
    expect(rBad2.sent[0][1].statusCode).toBe(403);
    expect(rBad2.sent[0][1].payload.code).toBe('environment_mismatch');

    RED._instantiate(
      'paymos-config',
      { id: 'cfg_bad_wh_3', environment: 'sandbox' },
      { webhookSecret: liveSecret },
    );
    const whBad3 = RED._instantiate('paymos-webhook', { id: 'wh_bad_3', config: 'cfg_bad_wh_3' });
    const rBad3 = await RED._trigger(whBad3, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(liveSecret, 1700000000, sandboxPayload) },
      payload: sandboxPayload,
    });
    expect(rBad3.sent[0][0]).toBeNull();
    expect(rBad3.sent[0][1].statusCode).toBe(403);
    expect(rBad3.sent[0][1].payload.code).toBe('environment_mismatch');

    // 5. Matching Live and Sandbox environments pass cleanly on output 1
    const rOkLive = await RED._trigger(whLive, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(liveSecret, 1700000000, livePayload) },
      payload: livePayload,
    });
    expect(rOkLive.sent[0][1]).toBeNull();
    expect(rOkLive.sent[0][0].statusCode).toBe(200);
    expect(rOkLive.sent[0][0].paymos.verified).toBe(true);

    const rOkSb = await RED._trigger(whSb, {
      headers: { 'X-Webhook-Signature': signWebhookHeader(testSecret, 1700000000, sandboxPayload) },
      payload: sandboxPayload,
    });
    expect(rOkSb.sent[0][1]).toBeNull();
    expect(rOkSb.sent[0][0].statusCode).toBe(200);
    expect(rOkSb.sent[0][0].paymos.verified).toBe(true);
  });

  it('paymos-invoice never leaks raw network Error.message or API secrets in ProblemDetails', async () => {
    const RED = createMockRed();
    const leakedSecret = 'sk_test_never_expose_me_999';
    RED._instantiate(
      'paymos-config',
      { id: 'cfg_err_leak', environment: 'sandbox', defaultProjectId: 'prj_1' },
      { apiKey: 'pk_test_leakcheck123', apiSecret: leakedSecret },
    );

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error(`socket hang up with header ${leakedSecret}`);
      }),
    );

    const node = RED._instantiate('paymos-invoice', {
      id: 'inv_leak_test',
      config: 'cfg_err_leak',
      operation: 'create',
    });

    const msg = { payload: { amount: '10.00', currency: 'USD', external_order_id: 'ord-leak-1' } };
    const res = await RED._trigger(node, msg);

    expect(res.doneErr).toBeDefined();
    expect(res.doneErr.message).not.toContain(leakedSecret);
    expect(res.doneErr.message).not.toContain('socket hang up');
    expect(msg.paymosError.status).toBe(502);
    expect(msg.paymosError.code).toBe('transport_error');
    expect(msg.paymosError.type).toBe('https://paymos.io/docs/errors/codes#transport_error');
    expect(JSON.stringify(msg.paymosError)).not.toContain(leakedSecret);
    expect(JSON.stringify(msg.paymosError)).not.toContain('socket hang up');
  });
});
