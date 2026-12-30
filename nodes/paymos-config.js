'use strict';

const {
  PAYMOS_API_ORIGIN,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PAYMOS_MAX_TIMEOUT_MS,
  PAYMOS_MIN_TIMEOUT_MS,
} = require('../lib/constants');
const { PaymosClient } = require('../lib/client');
const { PaymosConfigurationError } = require('../lib/errors');
const {
  assertCanonicalApiOrigin,
  validateCurrency,
  validateEnvironment,
} = require('../lib/validation');

const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');

function classifyWebhookSecretEnvironment(secret) {
  if (typeof secret !== 'string') {
    return null;
  }
  const lower = secret.trim().toLowerCase();
  if (lower.startsWith('whsec_live_')) {
    return 'live';
  }
  if (lower.startsWith('whsec_test_')) {
    return 'sandbox';
  }
  return null;
}

function parseTimeoutMs(raw) {
  if (raw === undefined || raw === null || raw === '') {
    return PAYMOS_DEFAULT_TIMEOUT_MS;
  }
  const parsed = typeof raw === 'number' ? raw : /^\d+$/.test(String(raw).trim()) ? Number(String(raw).trim()) : Number.NaN;
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < PAYMOS_MIN_TIMEOUT_MS ||
    parsed > PAYMOS_MAX_TIMEOUT_MS
  ) {
    return Number.NaN;
  }
  return parsed;
}

module.exports = function registerPaymosConfig(RED) {
  function PaymosConfigNode(config) {
    RED.nodes.createNode(this, config);

    this.name = typeof config.name === 'string' ? config.name.trim() : '';
    this.environment = typeof config.environment === 'string' ? config.environment.trim() : 'sandbox';
    this.defaultProjectId =
      typeof config.defaultProjectId === 'string' ? config.defaultProjectId.trim() : '';
    this.defaultCurrency =
      typeof config.defaultCurrency === 'string' && config.defaultCurrency.trim() !== ''
        ? config.defaultCurrency.trim().toUpperCase()
        : 'USD';
    this.timeoutMs = parseTimeoutMs(config.timeoutMs);

    // Locked strictly to https://api.paymos.io. Capture any tampered flow JSON override
    // so every client factory fails closed rather than issuing SSRF requests.
    this._tamperedOrigin =
      config.baseUrl !== undefined && config.baseUrl !== null && config.baseUrl !== ''
        ? config.baseUrl
        : config.apiOrigin !== undefined && config.apiOrigin !== null && config.apiOrigin !== ''
          ? config.apiOrigin
          : undefined;
    this.apiOrigin = PAYMOS_API_ORIGIN;

    const getCred = (field) => {
      const creds = this.credentials;
      if (!creds || typeof creds !== 'object') {
        return '';
      }
      const val = creds[field];
      return typeof val === 'string' ? val.trim() : '';
    };

    this.getAllSecrets = () => {
      const list = [];
      for (const field of [
        'apiKey',
        'apiSecret',
        'payoutApiKey',
        'payoutApiSecret',
        'webhookSecret',
        'webhookSecretSecondary',
      ]) {
        const val = getCred(field);
        if (val !== '') {
          list.push(val);
        }
      }
      return list;
    };

    this.getValidatedEnvironment = () => validateEnvironment(this.environment);

    this.getValidatedDefaultCurrency = () => validateCurrency(this.defaultCurrency);

    this.getValidatedTimeoutMs = () => {
      if (!Number.isSafeInteger(this.timeoutMs)) {
        throw new PaymosConfigurationError(
          `Request timeoutMs must be an integer between ${PAYMOS_MIN_TIMEOUT_MS} and ${PAYMOS_MAX_TIMEOUT_MS}.`,
          { code: 'invalid_timeout', field: 'timeoutMs', secrets: this.getAllSecrets() },
        );
      }
      return this.timeoutMs;
    };

    this.getPaymentClient = (options = {}) => {
      assertCanonicalApiOrigin(this._tamperedOrigin);
      const env = this.getValidatedEnvironment();
      const timeoutMs = this.getValidatedTimeoutMs();
      return new PaymosClient({
        ...options,
        baseUrl: PAYMOS_API_ORIGIN,
        environment: env,
        keyMode: 'payment',
        apiKey: getCred('apiKey'),
        apiSecret: getCred('apiSecret'),
        timeoutMs,
      });
    };

    this.getPayoutClient = (options = {}) => {
      assertCanonicalApiOrigin(this._tamperedOrigin);
      const env = this.getValidatedEnvironment();
      const timeoutMs = this.getValidatedTimeoutMs();
      return new PaymosClient({
        ...options,
        baseUrl: PAYMOS_API_ORIGIN,
        environment: env,
        keyMode: 'payout',
        apiKey: getCred('payoutApiKey'),
        apiSecret: getCred('payoutApiSecret'),
        timeoutMs,
      });
    };

    this.getPublicClient = (options = {}) => {
      assertCanonicalApiOrigin(this._tamperedOrigin);
      const env = this.getValidatedEnvironment();
      const timeoutMs = this.getValidatedTimeoutMs();
      return new PaymosClient({
        ...options,
        baseUrl: PAYMOS_API_ORIGIN,
        environment: env,
        keyMode: 'public',
        timeoutMs,
      });
    };

    this.getWebhookSecrets = () => {
      const secrets = [];
      const primary = getCred('webhookSecret');
      const secondary = getCred('webhookSecretSecondary');
      if (primary !== '') secrets.push(primary);
      if (secondary !== '') secrets.push(secondary);
      return secrets;
    };

    this.getValidatedWebhookEnvironment = () => {
      const env = this.getValidatedEnvironment();
      const secrets = this.getWebhookSecrets();
      for (const secret of secrets) {
        const secretEnv = classifyWebhookSecretEnvironment(secret);
        if (secretEnv !== null && secretEnv !== env) {
          throw new PaymosConfigurationError(
            `Webhook signing secret environment (${secretEnv}) does not match configured environment (${env}).`,
            {
              status: 403,
              code: 'environment_mismatch',
              field: 'webhookSecret',
              secrets: this.getAllSecrets(),
            },
          );
        }
      }
      return env;
    };

    this.toJSON = () => ({
      id: this.id,
      type: 'paymos-config',
      name: this.name,
      environment: this.environment,
      apiOrigin: this.apiOrigin,
      defaultProjectId: this.defaultProjectId,
      defaultCurrency: this.defaultCurrency,
      timeoutMs: this.timeoutMs,
    });

    this[CUSTOM_INSPECT_SYMBOL] = () => this.toJSON();
  }

  RED.nodes.registerType('paymos-config', PaymosConfigNode, {
    credentials: {
      apiKey: { type: 'text' },
      apiSecret: { type: 'password' },
      payoutApiKey: { type: 'text' },
      payoutApiSecret: { type: 'password' },
      webhookSecret: { type: 'password' },
      webhookSecretSecondary: { type: 'password' },
    },
  });
};
