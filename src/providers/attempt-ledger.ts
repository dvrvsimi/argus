/**
 * Audit-Scoped Provider Attempt Ledger (roadmap §2.2, feeds §2.5)
 *
 * Records every logical provider call executed through the ProviderCallRunner
 * together with all of its physical attempts and its single terminal outcome.
 * Phase-2b reporting aggregates this ledger into the `providerExecution`
 * report block; this module only captures and holds the records.
 *
 * LIFETIME: mirrors the repository access policy in engine/sdk-client.ts.
 * Audits use AsyncLocalStorage-backed runtime state; the module-level fallback
 * exists only for standalone calls and tests outside an audit.
 */

import type {
  CallIntent,
  ProviderCallOutcome,
  ProviderFailureKind,
  RouterConfig,
} from './types.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import type { PromptManifest } from './prompt-manifest.js';
import { projectProviderDiagnostics, type RedactedProviderDiagnostics } from './outcomes.js';

export interface LogicalCallRecord {
  callId: string;
  callName: string;
  intent: CallIntent;
  /** ISO-8601 start time of the logical call. */
  startedAt: string;
  durationMs: number;
  /** Hash-only identity of prompt components for forensic comparison. */
  promptManifest?: PromptManifest;
  /** Terminal outcome; `attempts` retains every physical attempt. */
  outcome: ProviderCallOutcome;
}

export class AttemptLedger {
  private records: LogicalCallRecord[] = [];

  record(entry: LogicalCallRecord): void {
    this.records.push(entry);
  }

  getAll(): readonly LogicalCallRecord[] {
    return this.records;
  }

  get size(): number {
    return this.records.length;
  }
}

let currentAttemptLedger: AttemptLedger | null = null;

/**
 * Set (or clear, with null) the attempt ledger recorded into by all
 * subsequent provider calls in this process. Returns the previous ledger so
 * the caller can stash/restore it in tests.
 */
export function setAttemptLedger(ledger: AttemptLedger | null): AttemptLedger | null {
  const auditState = getAuditRuntimeState();
  if (auditState) {
    const previous = auditState.attemptLedger ?? null;
    auditState.attemptLedger = ledger;
    return previous;
  }
  const previous = currentAttemptLedger;
  currentAttemptLedger = ledger;
  return previous;
}

/** The currently installed audit-scoped ledger, if any. */
export function getAttemptLedger(): AttemptLedger | null {
  const auditState = getAuditRuntimeState();
  if (auditState) return auditState.attemptLedger ?? null;
  return currentAttemptLedger;
}

/**
 * Clear the audit-scoped attempt ledger. Called by the orchestrator's
 * `finally` path so standalone calls after an audit (or a crashed audit)
 * never append to a previous audit's records.
 */
export function clearAttemptLedger(): void {
  const auditState = getAuditRuntimeState();
  if (auditState) {
    auditState.attemptLedger = null;
    return;
  }
  currentAttemptLedger = null;
}

// ─── Phase-2b Aggregation (roadmap §2.5) ────────────────────────────────────

export interface ProviderExecutionBucket {
  calls: number;
  attempts: number;
  completed: number;
  refused: number;
  failed: number;
}

/**
 * Provider-health summary for one audit (roadmap §2.5). `retried` counts
 * logical calls with more than one physical attempt; `fallbackSucceeded`
 * counts logical calls that reached `completed` only after an earlier
 * attempt on a DIFFERENT provider failed or was refused.
 */
export interface ProviderExecutionSummary {
  /** Content-free audit-scoped routing policy used for this run. */
  routingPolicy?: {
    defaultProvider: RouterConfig['defaultProvider'];
    providerOverrides: NonNullable<RouterConfig['providerOverrides']>;
    refusalFallback: boolean;
    refusalFallbackProvider: RouterConfig['refusalFallbackProvider'] | null;
    providerFallback: boolean;
    providerFallbackProvider: RouterConfig['providerFallbackProvider'] | null;
    maxAttemptsPerProvider: number;
  };
  calls: number;
  attempts: number;
  /** Adapter-observable request/session boundaries nested under attempts. */
  requests: number;
  directRequests: number;
  opaqueSessions: number;
  unobservedAdapterSessions: number;
  completedRequests: number;
  failedRequests: number;
  cancelledRequests: number;
  completed: number;
  refused: number;
  failed: number;
  retried: number;
  fallbackSucceeded: number;
  /** Sum of every attempt cost the provider reported across every phase. */
  knownCostUsd: number;
  /** Physical attempts whose provider did not return a price. */
  unpricedAttempts: number;
  /** Request-level price total; kept separate from aggregate attempt cost. */
  knownRequestCostUsd: number;
  unpricedRequests: number;
  byProvider: Record<string, ProviderExecutionBucket>;
  byPhase: Record<string, ProviderExecutionBucket>;
  failuresByKind: Partial<Record<ProviderFailureKind, number>>;
  /** Content-free per-call provenance for refusal/performance comparison. */
  logicalCalls: Array<{
    callId: string;
    callName: string;
    phase: string;
    role: CallIntent['role'];
    promptManifest?: PromptManifest;
    attempts: Array<{
      attemptId: string;
      provider: string;
      model: string;
      outcome: 'completed' | 'refused' | 'failed' | 'cancelled';
      routeReason: string;
      failureKind?: ProviderFailureKind;
      providerDiagnostics?: RedactedProviderDiagnostics;
      durationMs: number;
      terminationStage?: import('./outcomes.js').ProviderFailure['terminationStage'];
      decision: {
        action: 'retry-same-provider' | 'fallback-selected' | 'completed' | 'refused-terminal' | 'failed-terminal' | 'cancelled-terminal';
        cause?: ProviderFailureKind;
      };
      requestIds: string[];
    }>;
  }>;
}

/**
 * Phase attribution for a logical call. Finer than the router role where the
 * call name carries a distinct phase (protocol-synthesis runs under the recon
 * role, poc_generation under the hunter role). Unknown call names land in an
 * explicit 'other' bucket instead of silently inheriting the intent role
 * (which defaults to 'hunter' upstream, hiding attribution mistakes).
 */
export function inferCallPhase(callName: string, role: CallIntent['role']): string {
  void role; // role is retained for API compatibility; unknown names → 'other'.
  const lower = callName.toLowerCase();
  if (lower.includes('synthesis')) return 'protocol-synthesis';
  if (lower.startsWith('recon')) return 'recon';
  if (lower.startsWith('hunter_') || lower.startsWith('targeted_')) return 'hunter';
  // Word-boundary-safe 'valid': matches validator/validate call names without
  // catching unrelated names like 'invalidate-cache'.
  if (lower.startsWith('falsify_') || /(?:^|[^a-z])valid/.test(lower)) return 'falsifier';
  if (lower.startsWith('poc')) return 'poc';
  return 'other';
}

function emptyBucket(): ProviderExecutionBucket {
  return { calls: 0, attempts: 0, completed: 0, refused: 0, failed: 0 };
}

function addToBucket(bucket: ProviderExecutionBucket, record: LogicalCallRecord): void {
  bucket.calls++;
  bucket.attempts += record.outcome.attempts.length;
  if (record.outcome.kind === 'completed') bucket.completed++;
  else if (record.outcome.kind === 'refused') bucket.refused++;
  else bucket.failed++;
}


function addAttemptToProviderBucket(
  bucket: ProviderExecutionBucket,
  attempt: ProviderCallOutcome['attempts'][number],
): void {
  bucket.attempts++;
  if (attempt.outcome === 'completed') bucket.completed++;
  else if (attempt.outcome === 'refused') bucket.refused++;
  else bucket.failed++;
}

/** Aggregate the audit-scoped ledger into the §2.5 providerExecution block. */
export function summarizeAttemptLedger(
  ledger: Pick<AttemptLedger, 'getAll'> | null,
  routerConfig?: RouterConfig,
): ProviderExecutionSummary {
  const summary: ProviderExecutionSummary = {
    calls: 0,
    attempts: 0,
    requests: 0,
    directRequests: 0,
    opaqueSessions: 0,
    unobservedAdapterSessions: 0,
    completedRequests: 0,
    failedRequests: 0,
    cancelledRequests: 0,
    completed: 0,
    refused: 0,
    failed: 0,
    retried: 0,
    fallbackSucceeded: 0,
    knownCostUsd: 0,
    unpricedAttempts: 0,
    knownRequestCostUsd: 0,
    unpricedRequests: 0,
    byProvider: {},
    byPhase: {},
    failuresByKind: {},
    logicalCalls: [],
    ...(routerConfig ? {
      routingPolicy: {
        defaultProvider: routerConfig.defaultProvider,
        providerOverrides: { ...(routerConfig.providerOverrides ?? {}) },
        refusalFallback: routerConfig.refusalFallback === true,
        refusalFallbackProvider: routerConfig.refusalFallbackProvider ?? null,
        providerFallback: routerConfig.providerFallback === true,
        providerFallbackProvider: routerConfig.providerFallbackProvider ?? null,
        maxAttemptsPerProvider: routerConfig.maxAttemptsPerProvider ?? 4,
      },
    } : {}),
  };
  if (!ledger) return summary;

  for (const record of ledger.getAll()) {
    const { outcome } = record;
    summary.logicalCalls.push({
      callId: record.callId,
      callName: record.callName,
      phase: inferCallPhase(record.callName, record.intent.role),
      role: record.intent.role,
      promptManifest: record.promptManifest,
      attempts: outcome.attempts.map((attempt, index) => {
        const next = outcome.attempts[index + 1];
        const action = next
          ? next.provider === attempt.provider ? 'retry-same-provider' as const : 'fallback-selected' as const
          : attempt.outcome === 'completed' ? 'completed' as const
            : attempt.outcome === 'refused' ? 'refused-terminal' as const
              : attempt.outcome === 'cancelled' ? 'cancelled-terminal' as const
                : 'failed-terminal' as const;
        return {
        attemptId: attempt.attemptId,
        provider: attempt.provider,
        model: attempt.model,
        outcome: attempt.outcome,
        routeReason: attempt.routeReason,
        failureKind: attempt.failure?.kind,
        providerDiagnostics: projectProviderDiagnostics({
          ...attempt.providerDiagnostics,
          ...attempt.failure?.diagnostics,
        }),
        durationMs: attempt.durationMs,
        terminationStage: attempt.failure?.terminationStage,
        decision: { action, ...(attempt.failure ? { cause: attempt.failure.kind } : {}) },
        requestIds: (attempt.requests ?? []).map((request) => request.requestId),
        };
      }),
    });
    summary.calls++;
    summary.attempts += outcome.attempts.length;
    if (outcome.kind === 'completed') summary.completed++;
    else if (outcome.kind === 'refused') summary.refused++;
    else summary.failed++;

    if (outcome.attempts.length > 1) summary.retried++;
    if (outcome.kind === 'completed') {
      const terminal = outcome.attempts[outcome.attempts.length - 1];
      const recoveredFromOtherProvider = outcome.attempts
        .slice(0, -1)
        .some((attempt) =>
          (attempt.outcome === 'failed' || attempt.outcome === 'refused') &&
          attempt.provider !== terminal?.provider,
        );
      if (recoveredFromOtherProvider) summary.fallbackSucceeded++;
    }

    for (const attempt of outcome.attempts) {
      if (typeof attempt.costUsd === 'number' && Number.isFinite(attempt.costUsd)) {
        summary.knownCostUsd += attempt.costUsd;
      } else {
        summary.unpricedAttempts++;
      }
      if (attempt.failure) {
        const kind = attempt.failure.kind;
        summary.failuresByKind[kind] = (summary.failuresByKind[kind] ?? 0) + 1;
      }
      for (const request of attempt.requests ?? []) {
        summary.requests++;
        if (request.visibility === 'direct') summary.directRequests++;
        else summary.opaqueSessions++;
        if (request.visibility === 'unobserved-adapter-session') {
          summary.unobservedAdapterSessions++;
        }
        if (request.outcome === 'completed') summary.completedRequests++;
        else if (request.outcome === 'cancelled') summary.cancelledRequests++;
        else summary.failedRequests++;
        if (typeof request.costUsd === 'number' && Number.isFinite(request.costUsd)) {
          summary.knownRequestCostUsd += request.costUsd;
        } else {
          summary.unpricedRequests++;
        }
      }
    }
    // A post-processing failure occurs after the physical provider attempt
    // completed, so it correctly has no failed ProviderAttempt. Keep that
    // terminal logical failure visible without double-counting ordinary
    // terminal failures already attached to their failed attempt.
    if (
      outcome.kind === 'failed' &&
      !outcome.attempts.some((attempt) =>
        attempt.failure?.kind === outcome.failure.kind &&
        attempt.failure.provider === outcome.failure.provider &&
        attempt.failure.model === outcome.failure.model &&
        attempt.failure.message === outcome.failure.message,
      )
    ) {
      summary.failuresByKind[outcome.failure.kind] =
        (summary.failuresByKind[outcome.failure.kind] ?? 0) + 1;
    }

    // Provider buckets are physical-attempt views. A fallback call therefore
    // appears once in each provider it actually reached; route failures with
    // no physical attempt remain visible under the failed selection.
    const providersTouched = new Set<string>();
    for (const attempt of outcome.attempts) {
      providersTouched.add(attempt.provider);
      addAttemptToProviderBucket(
        summary.byProvider[attempt.provider] ??= emptyBucket(),
        attempt,
      );
    }
    for (const provider of providersTouched) summary.byProvider[provider].calls++;
    if (outcome.attempts.length === 0 && outcome.kind === 'failed') {
      const provider = outcome.failure.provider;
      const bucket = summary.byProvider[provider] ??= emptyBucket();
      bucket.calls++;
      bucket.failed++;
    }

    const phase = inferCallPhase(record.callName, record.intent.role);
    addToBucket(summary.byPhase[phase] ??= emptyBucket(), record);
  }

  return summary;
}
