/**
 * Finite execution budget governor for browser multi-agent runs.
 */

export class BudgetExceededError extends Error {
  constructor(kind, detail) {
    super(`WWAW execution budget exceeded (${kind}): ${detail}`);
    this.name = 'BudgetExceededError';
    this.kind = kind;
  }
}

export class ExecutionBudget {
  constructor(opts = {}) {
    this.maxDepth = opts.maxDepth ?? 4;
    this.maxInvocations = opts.maxInvocations ?? 16;
    this.maxRemoteCalls = opts.maxRemoteCalls ?? 6;
    this.maxConcurrency = opts.maxConcurrency ?? 4;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.startedAt = opts.now ? opts.now() : Date.now();
    this.now = opts.now || (() => Date.now());
    this.invocations = 0;
    this.remoteCalls = 0;
    this.inFlight = 0;
  }

  checkElapsed() {
    const elapsed = this.now() - this.startedAt;
    if (elapsed > this.timeoutMs) {
      throw new BudgetExceededError('timeout', `elapsed ${elapsed}ms > ${this.timeoutMs}ms`);
    }
  }

  enterInvocation(depth) {
    this.checkElapsed();
    if (depth > this.maxDepth) {
      throw new BudgetExceededError('max_depth', `depth ${depth} > ${this.maxDepth}`);
    }
    if (this.invocations + 1 > this.maxInvocations) {
      throw new BudgetExceededError('max_invocations', `${this.invocations + 1} > ${this.maxInvocations}`);
    }
    if (this.inFlight + 1 > this.maxConcurrency) {
      throw new BudgetExceededError('max_concurrency', `${this.inFlight + 1} > ${this.maxConcurrency}`);
    }
    this.invocations += 1;
    this.inFlight += 1;
  }

  leaveInvocation() {
    this.inFlight = Math.max(0, this.inFlight - 1);
  }

  recordRemoteCall() {
    this.checkElapsed();
    if (this.remoteCalls + 1 > this.maxRemoteCalls) {
      throw new BudgetExceededError('max_remote_calls', `${this.remoteCalls + 1} > ${this.maxRemoteCalls}`);
    }
    this.remoteCalls += 1;
  }

  snapshot() {
    return {
      invocations: this.invocations,
      remoteCalls: this.remoteCalls,
      inFlight: this.inFlight,
      elapsedMs: this.now() - this.startedAt,
    };
  }
}
