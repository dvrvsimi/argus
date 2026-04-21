/**
 * Phase 2: Verdict types and collection.
 *
 * Research: Datadog SAST FP filtering — engineers confirm/correct
 * classifications, feedback refines performance over time.
 * hrkrshnn: "have ways to give real human feedback on outputs."
 *
 * Every finding in every report can receive a verdict.
 * Verdicts persist across sessions in ~/.argus/verdicts.json.
 */

// ─── Verdict Status ──────────────────────────────────────────────────────────

export type VerdictStatus =
  | 'true_positive'    // finding was real and exploitable
  | 'true_but_known'   // real but already known/documented
  | 'false_positive'   // not actually exploitable
  | 'not_applicable'   // valid finding but out of scope
  | 'submitted'        // submitted to bug bounty
  | 'accepted'         // bounty accepted
  | 'rejected'         // bounty rejected (with reason)
  | 'pending';         // not yet reviewed

// ─── Verdict Record ──────────────────────────────────────────────────────────

export interface Verdict {
  /** Links to the finding ID in the audit report. */
  finding_id: string;
  /** Which audit produced this finding. */
  audit_id: string;
  /** Links to the span in the trace file (Phase 1). */
  trace_id: string;
  /** The verdict. */
  status: VerdictStatus;
  /** Why this verdict — free text from the reviewer. */
  reason?: string;
  /** ISO 8601 timestamp. */
  timestamp: string;
  /** Protocol name for cross-audit tracking. */
  protocol?: string;
  /** Vulnerability type slug for pattern tracking. */
  finding_type?: string;
  /** If accepted, the bounty amount in USD. */
  bounty_amount?: number;
}

// ─── Aggregated Stats ────────────────────────────────────────────────────────

export interface VerdictStats {
  total: number;
  by_status: Record<VerdictStatus, number>;
  by_type: Record<string, TypeStats>;
  /** false_positive / (true_positive + false_positive). */
  fp_rate: number;
  /** accepted / submitted. */
  acceptance_rate: number;
  /** Total bounty earnings in USD. */
  total_bounty_usd: number;
}

export interface TypeStats {
  total: number;
  true_positive: number;
  false_positive: number;
  fp_rate: number;
}

// ─── Stat Computation ────────────────────────────────────────────────────────

const ALL_STATUSES: VerdictStatus[] = [
  'true_positive', 'true_but_known', 'false_positive', 'not_applicable',
  'submitted', 'accepted', 'rejected', 'pending',
];

/**
 * Statuses that count as "confirmed real vulnerability."
 * true_positive = confirmed by reviewer.
 * accepted = confirmed by bounty platform.
 * true_but_known = real but already documented.
 * These are mutually exclusive — a finding can only have one status.
 */
export const TP_STATUSES: VerdictStatus[] = ['true_positive', 'accepted', 'true_but_known'];

export function computeStats(verdicts: Verdict[]): VerdictStats {
  const by_status = Object.fromEntries(
    ALL_STATUSES.map((s) => [s, 0]),
  ) as Record<VerdictStatus, number>;

  const by_type: Record<string, TypeStats> = {};
  let totalBounty = 0;

  for (const v of verdicts) {
    by_status[v.status]++;

    if (v.finding_type) {
      if (!by_type[v.finding_type]) {
        by_type[v.finding_type] = { total: 0, true_positive: 0, false_positive: 0, fp_rate: 0 };
      }
      by_type[v.finding_type].total++;
      // Count TP statuses (no double-counting — each verdict has exactly one status)
      if (TP_STATUSES.includes(v.status)) {
        by_type[v.finding_type].true_positive++;
      }
      if (v.status === 'false_positive') {
        by_type[v.finding_type].false_positive++;
      }
    }

    if (v.status === 'accepted' && v.bounty_amount) {
      totalBounty += v.bounty_amount;
    }
  }

  // Compute per-type FP rates
  for (const stats of Object.values(by_type)) {
    const denom = stats.true_positive + stats.false_positive;
    stats.fp_rate = denom > 0 ? stats.false_positive / denom : 0;
  }

  // Top-level TP count: sum of all TP statuses (no overlap, statuses are exclusive)
  const tp = TP_STATUSES.reduce((sum, s) => sum + by_status[s], 0);
  const fp = by_status.false_positive;
  const submitted = by_status.submitted + by_status.accepted + by_status.rejected;
  const accepted = by_status.accepted;

  return {
    total: verdicts.length,
    by_status,
    by_type,
    fp_rate: tp + fp > 0 ? fp / (tp + fp) : 0,
    acceptance_rate: submitted > 0 ? accepted / submitted : 0,
    total_bounty_usd: totalBounty,
  };
}
