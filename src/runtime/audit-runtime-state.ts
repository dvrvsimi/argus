import { AsyncLocalStorage } from 'node:async_hooks';

import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type { AttemptLedger } from '../providers/attempt-ledger.js';
import type { ModelRouter } from '../providers/router.js';
import type { ModelRole } from '../engine/sdk-client.js';

/**
 * Mutable state that belongs to exactly one audit. Keeping these bindings in
 * async-local storage lets independent audits share a process without sharing
 * provider selection, scope policy, or attempt accounting.
 */
export interface AuditRuntimeState {
  auditId: string;
  router?: ModelRouter;
  routerConfigSignature?: string;
  routerEnabled: boolean;
  accessPolicy?: RepositoryAccessPolicy | null;
  attemptLedger?: AttemptLedger | null;
  /** Provider-private, audit-scoped state such as lane circuit breakers. */
  providerState?: Map<string, unknown>;
  /** Per-task model choices supplied by this audit's caller, never ambient state. */
  modelOverrides?: Partial<Record<ModelRole, string>>;
  /** Audit-wide cancellation shared by every phase and provider call. */
  signal?: AbortSignal;
}

const auditRuntimeStorage = new AsyncLocalStorage<AuditRuntimeState>();

export function getAuditRuntimeState(): AuditRuntimeState | undefined {
  return auditRuntimeStorage.getStore();
}

export function runWithAuditRuntimeState<T>(
  state: AuditRuntimeState,
  run: () => Promise<T>,
): Promise<T> {
  return auditRuntimeStorage.run(state, run);
}
