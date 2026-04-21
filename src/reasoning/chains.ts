/**
 * Phase 4: Hypothesis lifecycle logging.
 *
 * VulAgent (2025): "vulnerability hypotheses structured with explicit
 * triggering conditions and execution paths" improved accuracy 6.6%,
 * reduced FP 36%.
 *
 * Every finding starts as a hypothesis. Every rejected hypothesis
 * is logged with a reason. This makes findings debuggable — when a
 * verdict says "false_positive," the reasoning chain tells you WHY
 * the hunter was fooled.
 */

import type { ReasoningChain } from '../types/index.js';
import type { Tracer } from '../trace/tracer.js';

/**
 * Log a hypothesis to the tracer.
 * Returns the span ID for later updates.
 */
export function logHypothesis(
  tracer: Tracer,
  parentSpanId: string,
  hypothesis: ReasoningChain['hypothesis'],
): string {
  const spanId = tracer.startSpan(
    'hypothesis',
    `${hypothesis.source}:${hypothesis.trigger.slice(0, 40)}`,
    parentSpanId,
  );
  tracer.addAttributes(spanId, {
    source: hypothesis.source,
    trigger: hypothesis.trigger,
    initial_confidence: hypothesis.initial_confidence,
  });
  return spanId;
}

/**
 * Resolve a hypothesis — either reported as a finding or rejected.
 */
export function resolveHypothesis(
  tracer: Tracer,
  spanId: string,
  resolution: ReasoningChain['resolution'],
  reason: string,
  evidenceFor: string[] = [],
  evidenceAgainst: string[] = [],
): void {
  tracer.endSpan(spanId, {
    outcome: resolution,
    rejection_reason: resolution !== 'reported' ? reason : undefined,
    evidence_for: evidenceFor,
    evidence_against: evidenceAgainst,
  });
}

/**
 * Build a ReasoningChain from the collected evidence.
 * This gets attached to FindingV2.reasoning.
 */
export function buildReasoningChain(
  source: ReasoningChain['hypothesis']['source'],
  trigger: string,
  confidence: ReasoningChain['hypothesis']['initial_confidence'],
  evidenceFor: string[],
  evidenceAgainst: string[],
  resolution: ReasoningChain['resolution'],
  resolutionReason: string,
): ReasoningChain {
  return {
    hypothesis: { source, trigger, initial_confidence: confidence },
    evidence_for: evidenceFor,
    evidence_against: evidenceAgainst,
    resolution,
    resolution_reason: resolutionReason,
  };
}

/**
 * Extract reasoning chain data from a raw finding's evidence fields.
 * Used when converting RawFinding (from MCP tool) into FindingV2.
 */
export function inferReasoningFromRawFinding(
  rawEvidence: {
    description: string;
    brokenAssumption?: string;
    exploitScenario?: string[];
    codeSnippet: string;
  },
  _perspective: string,
): ReasoningChain {
  const evidenceFor: string[] = [rawEvidence.codeSnippet];
  if (rawEvidence.exploitScenario?.length) {
    evidenceFor.push(...rawEvidence.exploitScenario);
  }

  return {
    hypothesis: {
      source: 'hunter_discovery',
      trigger: rawEvidence.brokenAssumption ?? rawEvidence.description.slice(0, 120),
      initial_confidence: 'medium', // default — hunter didn't explicitly rate
    },
    evidence_for: evidenceFor,
    evidence_against: [], // populated during falsification
    resolution: 'reported',
    resolution_reason: rawEvidence.description,
  };
}
