/**
 * Phase 6: Circuit breaker on finding types.
 *
 * Circuit breaker pattern (Fowler/Nygard): 83.5% reduction in cascading
 * failures. Claude Code denial tracking: maxConsecutiveDenials = 3.
 *
 * If users mark a finding type as false_positive N times in a row,
 * the breaker demotes that type. Demoted findings are still reported
 * but flagged as low_confidence.
 *
 * Requires accumulated verdict data from Phase 2 — the breaker only
 * trips after minSamples verdicts.
 */

import type { VerdictStore } from '../feedback/store.js';
import { TP_STATUSES } from '../feedback/verdicts.js';

// ─── Breaker State ───────────────────────────────────────────────────────────

export interface BreakerState {
  finding_type: string;
  consecutive_rejections: number;
  total_rejections: number;
  total_confirmations: number;
  status: 'active' | 'demoted' | 'disabled';
  last_updated: string;
}

export interface BreakerConfig {
  /** Consecutive FPs to trigger demotion. Default: 5. */
  maxConsecutiveRejections: number;
  /** FP rate above this triggers demotion. Default: 0.8. */
  maxFPRate: number;
  /** Minimum samples before the breaker can trip. Default: 10. */
  minSamples: number;
}

const DEFAULT_CONFIG: BreakerConfig = {
  maxConsecutiveRejections: 5,
  maxFPRate: 0.8,
  minSamples: 10,
};

// ─── Circuit Breaker ─────────────────────────────────────────────────────────

export class CircuitBreaker {
  private config: BreakerConfig;
  private states: Map<string, BreakerState> = new Map();

  constructor(config?: Partial<BreakerConfig>) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Refresh breaker state from verdict store.
   * Call this before each audit to pick up new verdicts.
   */
  async refresh(store: VerdictStore): Promise<void> {
    const verdicts = await store.getVerdicts();

    // Sort by timestamp ascending — consecutive count requires temporal order
    const sorted = [...verdicts]
      .filter((v) => v.finding_type && v.timestamp)
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

    // Group by finding_type
    const byType = new Map<string, { fp: number; tp: number; consecutive_fp: number }>();

    for (const v of sorted) {
      if (!v.finding_type) continue;

      if (!byType.has(v.finding_type)) {
        byType.set(v.finding_type, { fp: 0, tp: 0, consecutive_fp: 0 });
      }
      const entry = byType.get(v.finding_type)!;

      if (v.status === 'false_positive' || v.status === 'rejected') {
        entry.fp++;
        entry.consecutive_fp++;
      } else if (TP_STATUSES.includes(v.status)) {
        entry.tp++;
        entry.consecutive_fp = 0; // reset consecutive counter
      }
      // pending, submitted, not_applicable don't affect the breaker
    }

    // Update states
    for (const [type, counts] of byType) {
      const total = counts.fp + counts.tp;
      const fpRate = total > 0 ? counts.fp / total : 0;

      let status: BreakerState['status'] = 'active';

      if (total >= this.config.minSamples) {
        if (
          counts.consecutive_fp >= this.config.maxConsecutiveRejections ||
          fpRate >= this.config.maxFPRate
        ) {
          status = 'demoted';
        }
      }

      this.states.set(type, {
        finding_type: type,
        consecutive_rejections: counts.consecutive_fp,
        total_rejections: counts.fp,
        total_confirmations: counts.tp,
        status,
        last_updated: new Date().toISOString(),
      });
    }
  }

  /**
   * Check if a finding type is demoted.
   */
  isDemoted(findingType: string): boolean {
    const state = this.states.get(findingType);
    return state?.status === 'demoted' || state?.status === 'disabled';
  }

  /**
   * Get the state for a specific finding type.
   */
  getState(findingType: string): BreakerState | undefined {
    return this.states.get(findingType);
  }

  /**
   * Get all breaker states (for `argus breaker status`).
   */
  getAllStates(): BreakerState[] {
    return Array.from(this.states.values()).sort(
      (a, b) => b.total_rejections - a.total_rejections,
    );
  }

  /**
   * Get demoted finding types.
   */
  getDemotedTypes(): string[] {
    return this.getAllStates()
      .filter((s) => s.status === 'demoted')
      .map((s) => s.finding_type);
  }

  /**
   * Manually override a breaker state (e.g., re-enable a demoted type).
   */
  override(findingType: string, status: BreakerState['status']): void {
    const existing = this.states.get(findingType);
    if (existing) {
      this.states.set(findingType, {
        ...existing,
        status,
        last_updated: new Date().toISOString(),
      });
    }
  }
}
