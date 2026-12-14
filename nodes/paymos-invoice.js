'use strict';

const { PAYMOS_INVOICE_OPERATIONS } = require('../lib/constants');
const {
  PaymosConfigurationError,
  PaymosError,
  toSafeProblemDetails,
} = require('../lib/errors');

const ALLOWED_OPERATIONS = new Set(PAYMOS_INVOICE_OPERATIONS);

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val) && !Buffer.isBuffer(val);
}

function firstDefined(...values) {
  for (let i = 0; i < values.length; i += 1) {
    const v = values[i];
    if (v !== undefined && v !== null && v !== '') {
      return v;
    }
  }
  return undefined;
}

module.exports = function registerPaymosInvoice(RED) {
  function PaymosInvoiceNode(config) {
    RED.nodes.createNode(this, config);

    this.name = typeof config.name === 'string' ? config.name.trim() : '';
    this.configId = config.config;
    this.operation = typeof config.operation === 'string' ? config.operation.trim() : 'create';
    this.projectId = typeof config.projectId === 'string' ? config.projectId.trim() : '';
    this.currency = typeof config.currency === 'string' ? config.currency.trim() : '';
    this.network = typeof config.network === 'string' ? config.network.trim() : '';
    this.invoiceId = typeof config.invoiceId === 'string' ? config.invoiceId.trim() : '';
    this.reason = typeof config.reason === 'string' ? config.reason.trim() : '';
    this.stage = typeof config.stage === 'string' ? config.stage.trim() : 'paid';
    this.limit = config.limit;
    this.statusFilter = typeof config.statusFilter === 'string' ? config.statusFilter.trim() : '';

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

      const configNode = RED.nodes.getNode(node.configId);
      const secrets = configNode && typeof configNode.getAllSecrets === 'function'
        ? configNode.getAllSecrets()
        : [];

      try {
        if (!configNode || typeof configNode.getPaymentClient !== 'function') {
          throw new PaymosConfigurationError(
            'Paymos configuration node is missing. Select a valid paymos-config node.',
            { status: 500, code: 'missing_config', field: 'config' },
          );
        }

        const resolvedOperation =
          node.operation === 'dynamic'
            ? typeof msg.operation === 'string'
              ? msg.operation.trim()
              : ''
            : node.operation || 'create';

        if (!ALLOWED_OPERATIONS.has(resolvedOperation)) {
          throw new PaymosConfigurationError(
            `Unsupported invoice operation "${resolvedOperation}". Expected one of: ${PAYMOS_INVOICE_OPERATIONS.join(', ')}.`,
            { code: 'invalid_operation', field: 'operation', secrets },
          );
        }

        const client = configNode.getPaymentClient();
        const input = isPlainObject(msg.payload) ? msg.payload : {};

        node.status({ fill: 'blue', shape: 'dot', text: `invoice:${resolvedOperation}` });

        let result;
        let summaryText = resolvedOperation;

        if (resolvedOperation === 'create') {
          const projectId = firstDefined(
            input.project_id,
            input.projectId,
            node.projectId,
            configNode.defaultProjectId,
          );
          const currency = firstDefined(
            input.currency,
            node.currency,
            configNode.defaultCurrency,
            'USD',
          );
          const externalOrderId = firstDefined(input.external_order_id, input.externalOrderId);
          const network = firstDefined(input.network, node.network);
          const customerFeePercent = firstDefined(
            input.customer_fee_percent,
            input.customerFeePercent,
          );
          const clientId = firstDefined(input.client_id, input.clientId);

          const createPayload = {
            project_id: projectId,
            amount: input.amount,
            currency,
            external_order_id: externalOrderId,
          };
          if (network !== undefined) {
            createPayload.network = network;
          }
          if (customerFeePercent !== undefined) {
            createPayload.customer_fee_percent = customerFeePercent;
          }
          if (clientId !== undefined) {
            createPayload.client_id = clientId;
          }
          if (Object.prototype.hasOwnProperty.call(input, 'products')) {
            createPayload.products = input.products;
          }

          result = await client.createInvoice(createPayload);
          summaryText = result.invoice_id
            ? `${result.invoice_id} (${result.status || 'created'})`
            : 'created';
        } else if (resolvedOperation === 'get') {
          const invoiceId = firstDefined(
            input.invoice_id,
            input.invoiceId,
            typeof msg.payload === 'string' ? msg.payload.trim() : undefined,
            node.invoiceId,
          );
          result = await client.getInvoice(invoiceId);
          summaryText = result.invoice_id
            ? `${result.invoice_id} (${result.status || 'ok'})`
            : 'fetched';
        } else if (resolvedOperation === 'list') {
          const listParams = {
            project_id: firstDefined(
              input.project_id,
              input.projectId,
              node.projectId,
              configNode.defaultProjectId,
            ),
            status: firstDefined(input.status, node.statusFilter),
            external_order_id: firstDefined(input.external_order_id, input.externalOrderId),
            created_from: firstDefined(input.created_from, input.createdFrom),
            created_to: firstDefined(input.created_to, input.createdTo),
            limit: firstDefined(input.limit, node.limit),
            cursor: input.cursor,
          };
          result = await client.listInvoices(listParams);
          const count = Array.isArray(result.items) ? result.items.length : 0;
          summaryText = `${count} invoice${count === 1 ? '' : 's'}`;
        } else if (resolvedOperation === 'cancel') {
          const invoiceId = firstDefined(input.invoice_id, input.invoiceId, node.invoiceId);
          const reason = firstDefined(input.reason, node.reason);
          result = await client.cancelInvoice(invoiceId, reason);
          summaryText = result.invoice_id ? `${result.invoice_id} (cancelled)` : 'cancelled';
        } else if (resolvedOperation === 'simulate') {
          const invoiceId = firstDefined(input.invoice_id, input.invoiceId, node.invoiceId);
          const stage = firstDefined(input.stage, node.stage, 'paid');
          result = await client.simulateInvoicePayment(invoiceId, stage);
          summaryText = result.invoice_id
            ? `${result.invoice_id} (${result.status || stage})`
            : `simulated:${stage}`;
        }

        msg.payload = result;
        msg.paymos = {
          operation: resolvedOperation,
          environment: client.environment,
          invoiceId: result && typeof result.invoice_id === 'string' ? result.invoice_id : undefined,
          status: result && typeof result.status === 'string' ? result.status : undefined,
          paymentUrl:
            result && typeof result.payment_url === 'string' ? result.payment_url : undefined,
        };

        node.status({ fill: 'green', shape: 'dot', text: summaryText });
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

  RED.nodes.registerType('paymos-invoice', PaymosInvoiceNode);
};
