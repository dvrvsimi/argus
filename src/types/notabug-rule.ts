/**
 * Typed notABug rules — the "memory as gate" layer.
 *
 * Prose entries in `ProtocolEntry.notABug: string[]` are matched fuzzily by
 * `src/verify/falsifier.ts:matchesNotABug` (phrase hits + token overlap). That
 * matcher is conservative for high-severity claims: it downgrades to
 * `needs-context` rather than killing, because a prose rule's intent is
 * ambiguous to the matcher.
 *
 * Typed rules carry their intent explicitly:
 *   - `appliesTo` — structured match criteria (no fuzzy guessing)
 *   - `verdict` — what to do on match (kill / downgrade / force-llm-check)
 *   - `confidence` — calibrated threshold for acting on the verdict
 *
 * Typed and prose rules COEXIST: typed rules ship in
 * `ProtocolEntry.notABugRules` and are evaluated first; prose rules remain
 * in `ProtocolEntry.notABug` and fall through as today. Migration is
 * incremental — entries move from prose to typed only after manual
 * verification that the rule kills the intended FP and nothing else.
 */

import type { Severity } from './index.js';

export type NotABugVerdict =
  /** Drop the finding outright. Logged with rule id. */
  | 'kill'
  /** Preserve the finding but tag it `needs-context` with rule as evidence_against. */
  | 'downgrade-to-context'
  /** Forward to a constrained LLM call asking it to commit to KILL or KEEP. */
  | 'force-llm-check';

export type NotABugConfidence = 'high' | 'medium' | 'low';

export interface NotABugRuleAppliesTo {
  /** Protocol ids (e.g. ["graph-horizon"]). Empty = any protocol. */
  protocols?: string[];
  /**
   * File path patterns. Each entry is either a glob (`**\/Foo.sol`) or a
   * regex anchored with `^` (`^packages/horizon/.*Staking\.sol$`).
   * Empty = any file.
   */
  filePatterns?: string[];
  /**
   * Candidate attack-class tokens matched against `finding.type` (case-
   * insensitive substring). Empty = any class.
   */
  attackClasses?: string[];
  /**
   * Function-name regex patterns (case-insensitive). Empty = any function.
   */
  functionPatterns?: string[];
  /**
   * Distinctive keyword tokens. Match if AT LEAST minKeywordHits of these
   * appear in the candidate's description/brokenAssumption/exploitScenario.
   * Stop-words filtered. Empty = no keyword constraint.
   */
  descriptionKeywords?: string[];
  /** Minimum keyword hits required when `descriptionKeywords` is non-empty. Default 2. */
  minKeywordHits?: number;
  /**
   * Severity cap — rule only fires when the candidate's severity is at or
   * below this. Useful for "this is by-design but only ignore if Low/Info".
   * Omitted = no cap.
   */
  severityCap?: Severity;
}

export interface NotABugRule {
  /** Stable id, e.g. `graph-horizon-gtlw-isinitialized-base-guard`. */
  id: string;
  appliesTo: NotABugRuleAppliesTo;
  verdict: NotABugVerdict;
  confidence: NotABugConfidence;
  /** Short, human-readable reason shown in reports. */
  killReason: string;
  /** Full prose explanation — preserved for audit trail. */
  rationale: string;
  /** Citation: audit doc, prior finding id, NatSpec line, etc. */
  evidenceSource: string;
  /** ISO date the rule was added. */
  addedAt: string;
  /**
   * ISO date the rule was retired (e.g., when the underlying fix shipped
   * and the pattern is no longer by-design). Loader skips obsolete rules.
   */
  obsoletedAt?: string;
}

export interface NotABugRuleMatch {
  rule: NotABugRule;
  /** Composite score 0.0-1.0. */
  score: number;
  matchedFields: Array<'protocol' | 'file' | 'attackClass' | 'function' | 'keywords' | 'severityCap'>;
  /** Keyword tokens that hit, for evidence trace. */
  matchedKeywords: string[];
}

// ─── Source-Read Claim Classifier ───────────────────────────────────────────

/**
 * Pre-LLM deterministic gate: detect candidates that claim a guard is
 * missing, then grep the cited file for that guard. If the guard is present
 * the claim is structurally refuted — kill the candidate with a line
 * citation. This is a STRUCTURAL refutation, stronger than a fuzzy rule
 * match: we are reading the source the hunter cited and finding the thing
 * the hunter said wasn't there.
 *
 * Each classifier:
 *   - `matchesClaim`: does the candidate's text shape this classifier
 *     applies to (regex over type/description/brokenAssumption)
 *   - `presencePatterns`: regexes that, when matched in the cited file,
 *     refute the claim. ANY match in the file = refutation.
 *   - `killMessageFor`: render the audit evidence shown in the report.
 *
 * Classifiers are intentionally conservative: false negatives are
 * acceptable (typed rule or LLM still gets a chance). False positives
 * would silently drop real bugs — avoid those.
 */
export interface SourceReadClaimClassifier {
  id: string;
  /** Predicate over the candidate's combined claim text. */
  matchesClaim: (claimText: string) => boolean;
  /** ANY presence pattern matching the cited file refutes the claim. */
  presencePatterns: RegExp[];
  /** Optional file-wide refutations for global facts such as implementation locks or pragmas. */
  filePresencePatterns?: RegExp[];
  /**
   * Whether comments should be stripped from the file before greping.
   * Default is true — most classifiers (missing-initializer-guard, missing-
   * reentrancy-guard, missing-access-control) target CODE constructs and
   * would false-positive on documentation that mentions the pattern. The
   * `selector-collision-documented` classifier opts OUT because NatSpec /
   * block-comment design rationale IS its signal.
   */
  stripCommentsBeforeMatch?: boolean;
  /** Search the whole cited file or a local finding line window. Default: local window when line metadata exists. */
  presenceScope?: 'local-window' | 'file';
  /**
   * Fields to OMIT from the candidate text fed to `matchesClaim`. Defaults
   * to `[]` (use everything). Set to e.g. `['prerequisites','exploitScenario']`
   * for classifiers like `missing-access-control` where those sections
   * legitimately describe attacker capabilities ("any caller can invoke X")
   * but are NOT the candidate's bug claim. Without this exclusion the
   * classifier mis-routes and refutes the wrong claim category.
   *
   * Recognized values: 'type', 'description', 'brokenAssumption',
   * 'exploitScenario', 'prerequisites', 'codeSnippet', 'recommendation',
   * 'reasoning'.
   */
  excludeFields?: string[];
  /** Render the kill-message attached to the falsification result. */
  killMessageFor: (params: { file: string; matchedLineNumbers: number[]; matchedSnippets: string[] }) => string;
}
