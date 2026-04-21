/**
 * Per-audit metrics collection.
 *
 * Pulls data from the tracer (Phase 1), verdict store (Phase 2),
 * and circuit breaker (Phase 6) to produce a unified metrics view.
 */

import type { Tracer, TraceSummary } from '../trace/tracer.js';
import type { VerdictStats } from '../feedback/verdicts.js';
import type { VerdictStore } from '../feedback/store.js';
import type { CircuitBreaker } from '../breaker/rules.js';
import type { HunterRunResult } from '../agents/coordinator.js';

// ─── Audit Metrics ───────────────────────────────────────────────────────────

export interface AuditMetrics {
  /** Audit identifier. */
  audit_id: string;
  /** ISO 8601 timestamp. */
  timestamp: string;
  /** Target protocol/directory. */
  target: string;

  /** Trace summary (spans, tokens, cost, duration). */
  trace: TraceSummary;

  /** Per-perspective breakdown. */
  hunterRuns: HunterRunResult[];

  /** Findings breakdown. */
  findings: {
    total_raw: number;
    total_deduped: number;
    survived_falsification: number;
    by_severity: Record<string, number>;
    by_type: Record<string, number>;
    demoted: number; // flagged by circuit breaker
  };

  /** Cumulative verdict stats (across all audits). */
  verdicts?: VerdictStats;

  /** Circuit breaker state. */
  breaker_demoted: string[];
}

// ─── Metrics Builder ─────────────────────────────────────────────────────────

export async function buildAuditMetrics(
  auditId: string,
  target: string,
  tracer: Tracer,
  hunterRuns: HunterRunResult[],
  findingsRaw: number,
  findingsDeduped: number,
  findingsSurvived: number,
  findingsBySeverity: Record<string, number>,
  findingsByType: Record<string, number>,
  findingsDemoted: number,
  verdictStore?: VerdictStore,
  breaker?: CircuitBreaker,
): Promise<AuditMetrics> {
  const verdicts = verdictStore ? await verdictStore.getStats() : undefined;

  return {
    audit_id: auditId,
    timestamp: new Date().toISOString(),
    target,
    trace: tracer.getSummary(),
    hunterRuns,
    findings: {
      total_raw: findingsRaw,
      total_deduped: findingsDeduped,
      survived_falsification: findingsSurvived,
      by_severity: findingsBySeverity,
      by_type: findingsByType,
      demoted: findingsDemoted,
    },
    verdicts,
    breaker_demoted: breaker?.getDemotedTypes() ?? [],
  };
}
