/**
 * Structural regression suite types.
 *
 * `corpus.json` lists fixture entries (id + path). Each fixture directory
 * contains:
 *   - `expected.json` — declarative spec: candidates + assertions
 *   - `files/...` — Solidity source forming the fileContentMap
 *   - `README.md` — narrative for the fixture
 *
 * The runner loads each fixture, builds a synthetic FindingV2 per
 * `expected.candidates[]`, runs it through the deterministic gate sequence
 * (static checks, graph citations, source-read gate, typed notABug, prose
 * notABug, excluded attack classes), and verifies the `assertions` hold.
 *
 * Scope (v0.1): gates only — no LLM, no full extractor → graph pipeline.
 * The runner is intentionally focused on the deterministic shape so that
 * regressions in the gate behavior break tests deterministically.
 */

import type { FindingV2, Severity } from './index.js';

export interface CorpusFile {
  fixtures: CorpusEntry[];
}

export interface CorpusEntry {
  /** Stable id, e.g. "f1-graph-stale-snapshot". */
  id: string;
  /** Relative path from corpus.json to the fixture directory. */
  path: string;
}

export interface FixtureExpected {
  id: string;
  description: string;
  /** Which protocol profile to load for typed-rule context. */
  protocol: string;
  /**
   * Synthetic candidates fed through the gates. Each becomes a FindingV2
   * via `buildFindingFromCandidate` in the runner.
   */
  candidates: FixtureCandidate[];
  /** Assertions evaluated AFTER the gates run, against the result set. */
  assertions: FixtureAssertion[];
}

export interface FixtureCandidate {
  /** Used as the `id` of the synthesized FindingV2. */
  id: string;
  file: string;
  function?: string;
  lines: [number, number];
  type: string;
  severity: Severity;
  description: string;
  brokenAssumption?: string;
  codeSnippet?: string;
  exploitScenario?: string[];
  prerequisites?: string[];
  /** Override perspective; default `regression-fixture`. */
  perspective?: string;
}

export type FixtureAssertion =
  | {
      /**
       * No gate killed or downgraded the candidate. Used for REAL bugs:
       * F1, F5, etc. If any gate fires, the assertion fails (a regression).
       */
      kind: 'must-survive-all-gates';
      candidateId: string;
    }
  | {
      /**
       * A specific GATE (static, citation, source-read, excluded, prose
       * notABug) killed the candidate. `gate` is the gate id (e.g.
       * `source-read:missing-initializer-guard`, `prose-notabug`,
       * `excluded-attack-class`, `static`).
       */
      kind: 'must-be-killed-by-gate';
      candidateId: string;
      gate: string;
    }
  | {
      /**
       * A typed notABug rule matched with score ≥ 0.6 and confidence ≥ medium.
       * Per the current downgrade-to-context policy, this DOES NOT kill the
       * candidate; the falsifier later uses the rule's killReason as part of
       * the needs-context downgrade. The runner asserts the rule is in the
       * active typed-rule match.
       */
      kind: 'must-match-typed-rule';
      candidateId: string;
      ruleId: string;
    };

export interface GateOutcome {
  candidateId: string;
  /**
   * Hard kill: a gate produced a falsification result that REMOVES the
   * candidate from the survivors list in production. Static failure,
   * source-read gate, excluded attack class, low/info prose match with
   * `canAutoDisproveNotABug`.
   */
  killedByGate?: string;
  /**
   * Soft downgrade: a gate matched but the candidate SURVIVES with
   * `needs-context` status. High/critical prose match; any active typed-
   * rule match under the current downgrade-to-context policy.
   */
  downgradedByGate?: string;
  /** Kill or downgrade message captured from the gate. */
  gateMessage?: string;
  /**
   * Active typed-rule match if any (score ≥ 0.6, confidence ≥ medium).
   * Typed rules currently never kill — they always downgrade. The match
   * is also reflected in `downgradedByGate` for symmetry, but `activeTyped*`
   * exposes the rule id for the `must-match-typed-rule` assertion.
   */
  activeTypedRuleId?: string;
  activeTypedRuleScore?: number;
}

export interface FixtureResult {
  fixture: FixtureExpected;
  outcomes: GateOutcome[];
  /** Per-assertion pass/fail with reason. */
  assertions: Array<{
    assertion: FixtureAssertion;
    passed: boolean;
    detail: string;
  }>;
}

/** Helper for tests/runners that need the synthetic FindingV2. */
export function buildFindingFromCandidate(
  candidate: FixtureCandidate,
  fixtureId: string,
): FindingV2 {
  return {
    id: candidate.id,
    type: candidate.type as FindingV2['type'],
    severity: candidate.severity,
    confidence: 0.5,
    chain: 'evm',
    file: candidate.file,
    lines: candidate.lines,
    function: candidate.function,
    codeSnippet: candidate.codeSnippet ?? '',
    description: candidate.description,
    brokenAssumption: candidate.brokenAssumption,
    exploitScenario: candidate.exploitScenario ?? [],
    prerequisites: candidate.prerequisites ?? [],
    recommendation: '',
    references: [`fixture:${fixtureId}`],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: `fixture-${fixtureId}`,
    perspective: candidate.perspective ?? 'regression-fixture',
    reasoning: {
      hypothesis: {
        source: 'hunter_discovery',
        trigger: 'fixture-driven synthesis',
        initial_confidence: 'high',
      },
      evidence_for: [candidate.description],
      evidence_against: [],
      resolution: 'reported',
      resolution_reason: `fixture ${fixtureId} synthetic candidate`,
    },
  } as FindingV2;
}
