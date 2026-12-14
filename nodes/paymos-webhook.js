'use strict';

const {
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
} = require('../lib/constants');
const {
  PaymosConfigurationError,
  createProblemHttpHeaders,
  toSafeProblemDetails,
} = require('../lib/errors');
const { constructWebhookEvent, extractWebhookSignatureHeader } = require('../lib/webhook');

function parseStrictIntegerOption(raw, defaultValue) {
  if (raw === undefined || raw === null || raw === '') {
    return defaultValue;
  }
  if (typeof raw === 'number') {
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^-?\d+$/.test(trimmed)) {
      return Number(trimmed);
    }
    return Number.NaN;
  }
  return Number.NaN;
}

function resolveRawWebhookBody(msg) {
  if (msg && msg.req && typeof msg.req === 'object') {
    if (
      Buffer.isBuffer(msg.req.rawBody) ||
      msg.req.rawBody instanceof Uint8Array ||
      typeof msg.req.rawBody === 'string'
    ) {
      return msg.req.rawBody;
    }
  }
  if (
    msg &&
    (Buffer.isBuffer(msg.rawBody) ||
      msg.rawBody instanceof Uint8Array ||
      typeof msg.rawBody === 'string')
  ) {
    return msg.rawBody;
  }
  return msg ? msg.payload : undefined;
}

function resolveWebhookHeaders(msg) {
  if (msg && msg.req && msg.req.headers && typeof msg.req.headers === 'object') {
    return msg.req.headers;
  }
  if (msg && msg.headers && typeof msg.headers === 'object') {
    return msg.headers;
  }
  return undefined;
}

module.exports = function registerPaymosWebhook(RED) {
  function PaymosWebhookNode(config) {
    RED.nodes.createNode(this, config);

    this.name = typeof config.name === 'string' ? config.name.trim() : '';
    this.configId = config.config;
    this.toleranceSeconds = parseStrictIntegerOption(
      config.toleranceSeconds,
      PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    );
    this.maxPayloadBytes = parseStrictIntegerOption(
      config.maxPayloadBytes,
      PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
    );
    this.allowUnknownEventTypes = Boolean(config.allowUnknownEventTypes);

    const node = this;

    node.on('input', (msg, send, done) => {
      const safeSend =
        typeof send === 'function'
          ? send
          : (outputs) => {
              node.send(outputs);
            };
      const safeDone =
        typeof done === 'function'
          ? done
          : (err) => {
              if (err) {
                node.error(err, msg);
              }
            };

      const configNode = RED.nodes.getNode(node.configId);
      const allSecrets = configNode && typeof configNode.getAllSecrets === 'function'
        ? configNode.getAllSecrets()
        : [];

      try {
        if (!configNode || typeof configNode.getWebhookSecrets !== 'function') {
          throw new PaymosConfigurationError(
            'Paymos configuration node is missing. Configure a paymos-config node with a webhook signing secret.',
            { status: 500, code: 'missing_config', field: 'config' },
          );
        }

        const webhookSecrets = configNode.getWebhookSecrets();
        const headers = resolveWebhookHeaders(msg);
        const signatureHeader = extractWebhookSignatureHeader(headers);
        const rawBody = resolveRawWebhookBody(msg);

        const verified = constructWebhookEvent(rawBody, signatureHeader, webhookSecrets, {
          toleranceSeconds: node.toleranceSeconds,
          maxPayloadBytes: node.maxPayloadBytes,
          allowUnknownEventTypes: node.allowUnknownEventTypes,
        });

        const validMsg = {
          ...msg,
          payload: verified.event,
          topic: verified.event.event_type,
          statusCode: 200,
          paymos: {
            verified: true,
            eventId: verified.event.event_id,
            eventType: verified.event.event_type,
            version: verified.event.version,
            occurredAt: verified.event.occurred_at,
            signatureTimestamp: verified.timestamp,
            matchedSecretSlot: verified.matchedSecretSlot,
          },
        };

        node.status({ fill: 'green', shape: 'dot', text: verified.event.event_type });
        safeSend([validMsg, null]);
        safeDone();
      } catch (caught) {
        const problem = toSafeProblemDetails(caught, allSecrets);
        const invalidMsg = {
          ...msg,
          statusCode: problem.status,
          headers: createProblemHttpHeaders(),
          payload: problem,
          paymos: {
            verified: false,
            code: problem.code,
            status: problem.status,
          },
        };

        node.status({ fill: 'red', shape: 'ring', text: problem.code || 'invalid' });
        safeSend([null, invalidMsg]);
        safeDone();
      }
    });
  }

  RED.nodes.registerType('paymos-webhook', PaymosWebhookNode);
};
