import { performance } from 'node:perf_hooks';
import type { ConcreteProviderName } from './types.js';

export const DEFAULT_PROVIDER_ATTEMPT_POLICY = Object.freeze({
  maxAttemptsPerProvider: 2,
  maxFallbackAttempts: 1,
  maxConcurrentAttemptsByProvider: Object.freeze({ codex: 8, kimi: 4 }) as Readonly<Partial<Record<ConcreteProviderName, number>>>,
  timeoutMs: 10 * 60_000,
  extendedTimeoutMs: 15 * 60_000,
});

/** One monotonic budget, including setup; cancellation never resets the clock. */
export class ProviderAttemptDeadline {
  readonly controller = new AbortController();
  readonly signal: AbortSignal = this.controller.signal;
  private readonly expiresAt: number;
  private readonly timer: ReturnType<typeof setTimeout>;
  private readonly abort: () => void;
  constructor(timeoutMs: number, private readonly parent: AbortSignal | undefined, timeoutError: Error) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) throw new Error('Provider attempt timeout must be a positive integer');
    this.expiresAt = performance.now() + timeoutMs;
    this.abort = () => this.controller.abort(parent?.reason ?? Object.assign(new Error('Provider attempt cancelled'), { name: 'AbortError' }));
    this.timer = setTimeout(() => this.controller.abort(timeoutError), timeoutMs);
    if (parent?.aborted) this.abort();
    else parent?.addEventListener('abort', this.abort, { once: true });
  }
  remainingMs(): number { return Math.max(1, Math.ceil(this.expiresAt - performance.now())); }
  async run<T>(operation: () => Promise<T>): Promise<T> {
    if (this.signal.aborted) throw this.signal.reason;
    return new Promise<T>((resolve, reject) => {
      const abort = () => reject(this.signal.reason);
      this.signal.addEventListener('abort', abort, { once: true });
      Promise.resolve().then(() => {
        if (this.signal.aborted) throw this.signal.reason;
        return operation();
      }).then(resolve, reject).finally(() => this.signal.removeEventListener('abort', abort));
    });
  }
  dispose(): void { clearTimeout(this.timer); this.parent?.removeEventListener('abort', this.abort); }
}
