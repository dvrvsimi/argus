export class AuditCancelledError extends Error {
  readonly code = 'ARGUS_AUDIT_CANCELLED';

  constructor(message = 'Audit cancelled') {
    super(message);
    this.name = 'AuditCancelledError';
  }
}

export function combineAbortSignals(
  ...values: Array<AbortSignal | undefined>
): AbortSignal | undefined {
  const signals = values.filter((value): value is AbortSignal => value !== undefined);
  if (signals.length === 0) return undefined;
  if (signals.length === 1) return signals[0];
  return AbortSignal.any(signals);
}

export function throwIfAuditCancelled(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const reason = signal.reason;
  throw reason instanceof AuditCancelledError
    ? reason
    : new AuditCancelledError(reason instanceof Error ? reason.message : undefined);
}

export function isAuditCancellation(error: unknown, signal?: AbortSignal): boolean {
  return error instanceof AuditCancelledError || signal?.aborted === true;
}
