/**
 * Reasoning-chain extraction for raw hunter findings.
 *
 * The falsifier updates `resolution` post-hoc (see src/verify/falsifier.ts),
 * so chains created here start as 'reported' and are corrected downstream.
 */

import type { ReasoningChain } from '../types/index.js';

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
