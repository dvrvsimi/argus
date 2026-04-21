/**
 * Phase 7: Ground-truth pattern extraction (DEFERRED).
 *
 * This module activates only after Phase 2 has accumulated 50+ verdicts.
 * Extracting patterns without ground truth is the skills trap — LLM-extracted
 * patterns without verdict data are opinions, not knowledge.
 *
 * Research: Experience replay (NeurIPS) — reusing past experiences
 * improves sample efficiency.
 *
 * When activated, this will extract:
 * - Vulnerability types with highest true positive rate → prioritize in prompts
 * - Vulnerability types with highest FP rate → refine or suppress
 * - Protocol patterns where findings were consistently real
 * - Common falsification evidence that disproved findings
 */

import type { VerdictStore } from '../feedback/store.js';
import { TP_STATUSES } from '../feedback/verdicts.js';

const MIN_VERDICTS_FOR_EXTRACTION = 50;

export interface ExtractedPatterns {
  /** Types with best TP rate — boost in hunter prompts. */
  high_signal_types: Array<{ type: string; tp_rate: number; sample_count: number }>;
  /** Types with worst FP rate — add to falsifier checks. */
  high_noise_types: Array<{ type: string; fp_rate: number; sample_count: number }>;
  /** Protocols where findings were consistently real. */
  reliable_protocols: Array<{ protocol: string; tp_rate: number }>;
  /** Whether enough data exists for extraction. */
  ready: boolean;
  /** How many verdicts exist. */
  verdict_count: number;
}

/**
 * Check if enough data has accumulated for pattern extraction.
 */
export async function checkReadiness(store: VerdictStore): Promise<{
  ready: boolean;
  verdict_count: number;
  needed: number;
}> {
  const stats = await store.getStats();
  return {
    ready: stats.total >= MIN_VERDICTS_FOR_EXTRACTION,
    verdict_count: stats.total,
    needed: Math.max(0, MIN_VERDICTS_FOR_EXTRACTION - stats.total),
  };
}

/**
 * Extract patterns from accumulated verdicts.
 * Returns null if not enough data.
 *
 * TODO: Implement when Phase 2 reaches threshold.
 */
export async function extractPatterns(
  store: VerdictStore,
): Promise<ExtractedPatterns | null> {
  const readiness = await checkReadiness(store);

  if (!readiness.ready) {
    return {
      high_signal_types: [],
      high_noise_types: [],
      reliable_protocols: [],
      ready: false,
      verdict_count: readiness.verdict_count,
    };
  }

  const stats = await store.getStats();

  const high_signal_types = Object.entries(stats.by_type)
    .filter(([_, s]) => s.total >= 5) // minimum sample
    .map(([type, s]) => ({
      type,
      tp_rate: s.total > 0 ? s.true_positive / s.total : 0,
      sample_count: s.total,
    }))
    .filter((t) => t.tp_rate >= 0.5)
    .sort((a, b) => b.tp_rate - a.tp_rate);

  const high_noise_types = Object.entries(stats.by_type)
    .filter(([_, s]) => s.total >= 5)
    .map(([type, s]) => ({
      type,
      fp_rate: s.fp_rate,
      sample_count: s.total,
    }))
    .filter((t) => t.fp_rate >= 0.6)
    .sort((a, b) => b.fp_rate - a.fp_rate);

  // Protocol analysis from verdict data
  const verdicts = await store.getVerdicts();
  const byProtocol = new Map<string, { tp: number; total: number }>();
  for (const v of verdicts) {
    if (!v.protocol) continue;
    if (!byProtocol.has(v.protocol)) {
      byProtocol.set(v.protocol, { tp: 0, total: 0 });
    }
    const entry = byProtocol.get(v.protocol)!;
    entry.total++;
    if (TP_STATUSES.includes(v.status)) {
      entry.tp++;
    }
  }

  const reliable_protocols = Array.from(byProtocol.entries())
    .filter(([_, counts]) => counts.total >= 3)
    .map(([protocol, counts]) => ({
      protocol,
      tp_rate: counts.tp / counts.total,
    }))
    .filter((p) => p.tp_rate >= 0.5)
    .sort((a, b) => b.tp_rate - a.tp_rate);

  return {
    high_signal_types,
    high_noise_types,
    reliable_protocols,
    ready: true,
    verdict_count: readiness.verdict_count,
  };
}
