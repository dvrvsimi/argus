/**
 * Per-audit metrics collection.
 *
 * Pulls data from the tracer and verdict store to produce a unified metrics
 * view. Legacy circuit-breaker fields remain output-compatible, but active
 * audits do not load breaker state into their decision path.
 */

import type { Tracer, TraceSummary } from '../trace/tracer.js';
import type { VerdictStats } from '../feedback/verdicts.js';
import type { VerdictStore } from '../feedback/store.js';
import type { CircuitBreaker } from '../breaker/rules.js';
import type { HunterRunResult } from '../agents/coordinator.js';
import type { ProviderExecutionSummary } from '../providers/attempt-ledger.js';
import type { DiscoveryRecallSummaryV2 } from '../phases/discovery-recall.js';
import type { AuditCoverageSummary } from '../report/schema-v3.js';
import type { SourceBundleIdentity } from '../context/source-provenance.js';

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
    survived_but_excluded: number;
    by_severity: Record<string, number>;
    by_type: Record<string, number>;
    demoted: number; // artifact exclusions plus legacy breaker exclusions
    demoted_artifact: number;
    demoted_breaker: number;
  };

  /** Provider-health aggregation (roadmap §2.5) from the attempt ledger. */
  provider_execution?: ProviderExecutionSummary;

  /** Emitted-artifact vs canonical-claim recall split (roadmap §Phase 4). */
  discovery_recall_v2?: DiscoveryRecallSummaryV2;

  /** Same explicit coverage state emitted in report v3. */
  coverage?: AuditCoverageSummary;
  source_bundle_identity?: SourceBundleIdentity;

  /** Cumulative verdict stats (across all audits). */
  verdicts?: VerdictStats;

  /** Legacy circuit-breaker state (empty for active clean-room audits). */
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
  findingsSurvivedExcluded: number,
  findingsDemotedArtifact: number,
  findingsDemotedBreaker: number,
  totalCostUsd?: number,
  verdictStore?: VerdictStore,
  breaker?: CircuitBreaker,
  providerExecution?: ProviderExecutionSummary,
  discoveryRecallV2?: DiscoveryRecallSummaryV2,
  coverage?: AuditCoverageSummary,
  sourceBundleIdentity?: SourceBundleIdentity,
): Promise<AuditMetrics> {
  const verdicts = verdictStore ? await verdictStore.getStats() : undefined;
  const traceSummary = tracer.getSummary();
  if (typeof totalCostUsd === 'number') {
    traceSummary.total_cost_usd = totalCostUsd;
  }

  return {
    audit_id: auditId,
    timestamp: new Date().toISOString(),
    target,
    trace: traceSummary,
    hunterRuns,
    findings: {
      total_raw: findingsRaw,
      total_deduped: findingsDeduped,
      survived_falsification: findingsSurvived,
      survived_but_excluded: findingsSurvivedExcluded,
      by_severity: findingsBySeverity,
      by_type: findingsByType,
      demoted: findingsDemoted,
      demoted_artifact: findingsDemotedArtifact,
      demoted_breaker: findingsDemotedBreaker,
    },
    verdicts,
    provider_execution: providerExecution,
    discovery_recall_v2: discoveryRecallV2,
    coverage,
    source_bundle_identity: sourceBundleIdentity,
    breaker_demoted: breaker?.getDemotedTypes() ?? [],
  };
}
