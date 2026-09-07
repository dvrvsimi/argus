import { createHash } from 'node:crypto';
import {
  LEGACY_PROMPT_ADMISSION_TARGET_TOKENS,
  LEGACY_PROMPT_LOGICAL_CEILING_TOKENS,
  type PromptBudgetPolicy,
} from '../providers/model-context-limits.js';

export type PromptContentClass = 'source' | 'json-schema' | 'prose-xml' | 'unknown';

export interface PromptBudgetComponent {
  name: string;
  contentClass: PromptContentClass;
  bytes: number;
}

export interface PromptBudgetCalibrationSample {
  callName: string;
  provider: string;
  model: string;
  lane: string;
  requestNumber: number;
  components: PromptBudgetComponent[];
  estimatedTokens: number;
  actualInputTokens: number;
  cachedTokens: number;
  basisCharsPerToken: Record<PromptContentClass, number>;
  priorSampleChainSha256: string;
  sampleSha256: string;
}

export type PromptBudgetQueuedCalibration = Omit<
  PromptBudgetCalibrationSample,
  'callName' | 'requestNumber' | 'priorSampleChainSha256' | 'sampleSha256'
>;

export interface PromptBudgetDecision {
  schemaVersion: 1;
  estimatorVersion: '1';
  logicalCeilingTokens: number;
  admissionTargetTokens: number;
  policy?: Readonly<PromptBudgetPolicy>;
  components: PromptBudgetComponent[];
  estimatedTokens: number;
  admitted: boolean;
  effectiveCharsPerToken: Record<PromptContentClass, number>;
  calibrationChainSha256: string;
}

const INITIAL_CHARS_PER_TOKEN: Record<PromptContentClass, number> = {
  source: 3.3,
  'json-schema': 3.0,
  'prose-xml': 3.8,
  unknown: 3.0,
};

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${stableJson(record[key])}`).join(',')}}`;
}

function estimatedTokens(
  components: readonly PromptBudgetComponent[],
  charsPerToken: Readonly<Record<PromptContentClass, number>>,
): number {
  return Math.ceil(components.reduce((total, component) => total + component.bytes / charsPerToken[component.contentClass], 0));
}

/**
 * Audit-scoped conservative estimator. Observations may tighten admission but
 * never relax it. Its ordered sample chain makes later split decisions
 * replayable without persisting prompt content.
 */
export class PromptBudgetEstimator {
  private readonly charsPerToken: Record<PromptContentClass, number> = { ...INITIAL_CHARS_PER_TOKEN };
  private chainSha256 = sha256('argus-prompt-budget-v1');
  private readonly samples: PromptBudgetCalibrationSample[] = [];
  private readonly pending: Array<{ callName: string; input: PromptBudgetQueuedCalibration }> = [];

  decision(components: readonly PromptBudgetComponent[], policy?: Readonly<PromptBudgetPolicy>): PromptBudgetDecision {
    const admissionTargetTokens = policy?.admissionTargetTokens ?? LEGACY_PROMPT_ADMISSION_TARGET_TOKENS;
    const normalized = components.map((component) => ({
      ...component,
      bytes: Math.max(0, Math.floor(component.bytes)),
    }));
    const tokens = estimatedTokens(normalized, this.charsPerToken);
    return {
      schemaVersion: 1,
      estimatorVersion: '1',
      logicalCeilingTokens: policy?.logicalCeilingTokens ?? LEGACY_PROMPT_LOGICAL_CEILING_TOKENS,
      admissionTargetTokens,
      ...(policy === undefined ? {} : { policy }),
      components: normalized,
      estimatedTokens: tokens,
      admitted: admissionTargetTokens > 0 && tokens <= admissionTargetTokens,
      effectiveCharsPerToken: { ...this.charsPerToken },
      calibrationChainSha256: this.chainSha256,
    };
  }

  /**
   * Source allocation used by the semantic batcher. The remaining admission
   * budget is reserved for system/schema/profile/graph/prior-state material.
   * Calibration can only reduce this limit, so later rounds may split a
   * formerly valid batch but can never merge because of optimistic samples.
   */
  sourceBatchCharacterLimit(reservedTokens = 25_000, policy?: Readonly<PromptBudgetPolicy>): number {
    const admissionTargetTokens = policy?.admissionTargetTokens ?? LEGACY_PROMPT_ADMISSION_TARGET_TOKENS;
    const minimum = policy === undefined ? 1 : 0;
    const sourceTokens = Math.max(minimum, admissionTargetTokens - Math.max(0, Math.floor(reservedTokens)));
    // Hunter source is currently embedded in the cacheable prefix, whose
    // final admission component is classified as `unknown`. Use the stricter
    // of the source and enclosing-prefix ratios so heuristic batching cannot
    // allocate more bytes than the authoritative admission pass permits.
    const effectiveSourceRatio = Math.min(
      this.charsPerToken.source,
      this.charsPerToken.unknown,
    );
    return Math.max(minimum, Math.floor(sourceTokens * effectiveSourceRatio));
  }

  calibrate(input: Omit<PromptBudgetCalibrationSample, 'priorSampleChainSha256' | 'sampleSha256'>): PromptBudgetCalibrationSample {
    const priorSampleChainSha256 = this.chainSha256;
    const sampleBase = { ...input, priorSampleChainSha256 };
    const sampleSha256 = sha256(stableJson(sampleBase));
    const sample: PromptBudgetCalibrationSample = { ...sampleBase, sampleSha256 };
    this.samples.push(sample);
    this.chainSha256 = sha256(`${priorSampleChainSha256}\0${sampleSha256}`);

    if (input.actualInputTokens > input.estimatedTokens && input.estimatedTokens > 0) {
      const underestimation = input.actualInputTokens / input.estimatedTokens;
      for (const key of Object.keys(this.charsPerToken) as PromptContentClass[]) {
        // Every observation is interpreted against the estimator state that
        // produced it. Concurrent samples therefore converge on the strictest
        // observed ratio instead of compounding the same stale correction.
        const observedRatio = input.basisCharsPerToken[key] / underestimation;
        this.charsPerToken[key] = Math.max(1, Math.min(this.charsPerToken[key], observedRatio));
      }
    }
    return sample;
  }

  /** Queue concurrent observations; apply them in call-name order at a phase boundary. */
  queueCalibration(callName: string, input: PromptBudgetQueuedCalibration): void {
    this.pending.push({ callName, input });
  }

  flushCalibration(): readonly PromptBudgetCalibrationSample[] {
    const queued = this.pending.splice(0).sort((left, right) => left.callName.localeCompare(right.callName));
    const applied: PromptBudgetCalibrationSample[] = [];
    for (const entry of queued) {
      applied.push(this.calibrate({
        ...entry.input,
        callName: entry.callName,
        requestNumber: this.samples.length + 1,
      }));
    }
    return applied;
  }

  replay(samples: readonly PromptBudgetCalibrationSample[]): void {
    for (const sample of samples) {
      if (sample.priorSampleChainSha256 !== this.chainSha256) {
        throw new Error('prompt-budget calibration chain is not replayable from the active state');
      }
      const { priorSampleChainSha256: _prior, sampleSha256, ...input } = sample;
      const replayed = this.calibrate(input);
      if (replayed.sampleSha256 !== sampleSha256) {
        throw new Error('prompt-budget calibration sample digest mismatch');
      }
    }
  }

  calibrationSamples(): readonly PromptBudgetCalibrationSample[] {
    return this.samples;
  }
}

export function promptBudgetComponent(name: string, contentClass: PromptContentClass, value: string): PromptBudgetComponent {
  return { name, contentClass, bytes: Buffer.byteLength(value, 'utf8') };
}

export function promptUsageCalibrationTokens(usage: {
  input_tokens: number;
  cache_creation_input_tokens?: number;
  cache_read_input_tokens?: number;
}): { actualInputTokens: number; cachedTokens: number } {
  // Provider attempt records define input_tokens as total prompt input. Cache
  // counters are subsets retained for cache economics, not additive input.
  const actualInputTokens = Math.max(0, Math.floor(usage.input_tokens));
  const reportedCachedTokens = Math.max(0, Math.floor(
    (usage.cache_creation_input_tokens ?? 0) + (usage.cache_read_input_tokens ?? 0),
  ));
  return {
    actualInputTokens,
    cachedTokens: Math.min(actualInputTokens, reportedCachedTokens),
  };
}
