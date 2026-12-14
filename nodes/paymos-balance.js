'use strict';

const { PAYMOS_API_ORIGIN, PAYMOS_BALANCE_OPERATIONS } = require('../lib/constants');
const { PaymosClient } = require('../lib/client');
const {
  PaymosConfigurationError,
  PaymosError,
  toSafeProblemDetails,
} = require('../lib/errors');

const ALLOWED_OPERATIONS = new Set(PAYMOS_BALANCE_OPERATIONS);

module.exports = function registerPaymosBalance(RED) {
  function PaymosBalanceNode(config) {
    RED.nodes.createNode(this, config);

    this.name = typeof config.name === 'string' ? config.name.trim() : '';
    this.configId = config.config;
    this.operation = typeof config.operation === 'string' ? config.operation.trim() : 'balances';

    const node = this;

    node.on('input', async (msg, send, done) => {
      const safeSend =
        typeof send === 'function'
          ? send
          : (outMsg) => {
              node.send(outMsg);
            };
      const safeDone =
        typeof done === 'function'
          ? done
          : (err) => {
              if (err) {
                node.error(err, msg);
              }
            };

      const configNode = node.configId ? RED.nodes.getNode(node.configId) : null;
      const secrets = configNode && typeof configNode.getAllSecrets === 'function'
        ? configNode.getAllSecrets()
        : [];

      try {
        const resolvedOperation = node.operation || 'balances';
        if (!ALLOWED_OPERATIONS.has(resolvedOperation)) {
          throw new PaymosConfigurationError(
            `Unsupported balance operation "${resolvedOperation}". Expected "balances" or "time".`,
            { code: 'invalid_operation', field: 'operation', secrets },
          );
        }

        if (resolvedOperation === 'balances') {
          if (!configNode || typeof configNode.getPayoutClient !== 'function') {
            throw new PaymosConfigurationError(
              'Balances require a configured paymos-config node with a Payout API key (rk_live_* or rk_test_*).',
              { status: 403, code: 'payout_key_required', field: 'config', secrets },
            );
          }

          const client = configNode.getPayoutClient();
          node.status({ fill: 'blue', shape: 'dot', text: 'fetching balances' });

          const balances = await client.getBalances();
          const count = Array.isArray(balances) ? balances.length : 0;

          msg.payload = balances;
          msg.paymos = {
            operation: 'balances',
            environment: client.environment,
            count,
          };

          node.status({
            fill: 'green',
            shape: 'dot',
            text: `${count} asset balance${count === 1 ? '' : 's'}`,
          });
          safeSend(msg);
          safeDone();
          return;
        }

        // Unauthenticated GET /v1/time — works with or without a paymos-config node.
        const publicClient =
          configNode && typeof configNode.getPublicClient === 'function'
            ? configNode.getPublicClient()
            : new PaymosClient({
                baseUrl: PAYMOS_API_ORIGIN,
                environment: 'sandbox',
                keyMode: 'public',
              });

        node.status({ fill: 'blue', shape: 'dot', text: 'checking server time' });
        const timeInfo = await publicClient.getServerTime();

        msg.payload = timeInfo;
        msg.paymos = {
          operation: 'time',
          skewSeconds: timeInfo.skew_seconds,
          withinSigningWindow: timeInfo.within_signing_window,
        };

        node.status({
          fill: timeInfo.within_signing_window ? 'green' : 'yellow',
          shape: 'dot',
          text: `skew ${timeInfo.skew_seconds >= 0 ? '+' : ''}${timeInfo.skew_seconds}s`,
        });
        safeSend(msg);
        safeDone();
      } catch (caught) {
        const problem = toSafeProblemDetails(caught, secrets);
        msg.paymosError = problem;
        msg.statusCode = problem.status;

        node.status({ fill: 'red', shape: 'ring', text: problem.code || 'error' });
        const safeErr = new PaymosError(problem.detail, {
          status: problem.status,
          code: problem.code,
          title: problem.title,
          field: problem.field,
          errors: problem.errors,
          traceId: problem.trace_id,
          secrets,
        });
        safeDone(safeErr);
      }
    });
  }

  RED.nodes.registerType('paymos-balance', PaymosBalanceNode);
};
