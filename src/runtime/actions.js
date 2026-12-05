/**
 * Registered Same-Site Action Dispatcher (WWAW MVP Profile 0.3).
 * - Validates arguments against declared JSON Schema required fields & types.
 * - Requires explicit user confirmation showing destination + arguments before any write.
 * - On write timeout, fails closed with status="unknown_outcome" and NEVER blindly retries.
 */

export class ActionValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ActionValidationError';
  }
}

function validateArgsAgainstSchema(args, schema = {}) {
  if (!args || typeof args !== 'object') {
    throw new ActionValidationError('action arguments must be an object');
  }
  for (const req of schema.required || []) {
    if (args[req] === undefined || args[req] === null || args[req] === '') {
      throw new ActionValidationError(`missing required action field "${req}"`);
    }
  }
  const props = schema.properties || {};
  for (const [k, def] of Object.entries(props)) {
    if (args[k] !== undefined && def?.type) {
      const actual = Array.isArray(args[k]) ? 'array' : typeof args[k];
      if (actual !== def.type) {
        throw new ActionValidationError(`field "${k}" expected type ${def.type}, got ${actual}`);
      }
    }
  }
}

export class SiteActionDispatcher {
  constructor({ actions = {}, confirmWrite } = {}) {
    this.actions = actions;
    this.confirmWrite = confirmWrite;
  }

  async invoke(actionName, args) {
    const def = this.actions[actionName];
    if (!def) {
      throw new ActionValidationError(`unknown registered site action "${actionName}"`);
    }
    validateArgsAgainstSchema(args, def.inputSchema);

    if (def.isWrite) {
      if (typeof this.confirmWrite !== 'function') {
        return { status: 'denied', reason: 'no write confirmation handler configured' };
      }
      const approved = await this.confirmWrite({
        actionName,
        destination: def.destination || 'same-origin',
        arguments: args,
      });
      if (!approved) {
        return { status: 'denied', reason: 'user rejected write action' };
      }
    }

    const timeoutMs = def.timeoutMs ?? 5000;
    try {
      const result = await Promise.race([
        Promise.resolve().then(() => def.handler(args)),
        new Promise((_, reject) =>
          setTimeout(() => reject(Object.assign(new Error('action timeout'), { code: 'TIMEOUT' })), timeoutMs),
        ),
      ]);
      return { status: 'ok', result };
    } catch (err) {
      if (def.isWrite && err?.code === 'TIMEOUT') {
        // WWAW MUST: report unknown_outcome on write timeout; MUST NOT blindly retry.
        return {
          status: 'unknown_outcome',
          retried: false,
          reason: `Write action "${actionName}" timed out after ${timeoutMs}ms; outcome is unknown and was NOT retried.`,
        };
      }
      return { status: 'error', reason: err?.message || String(err) };
    }
  }
}
