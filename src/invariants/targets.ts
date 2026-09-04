import type { CandidateV2 } from '../agents/coordinator.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { CodebaseProfile } from '../types/index.js';
import type { VulnerabilityHypothesis } from '../context/semantic-detector.js';
import type { CanonicalDiscoveryClaim } from '../phases/canonical-claims.js';
import { coerceStringArray } from '../utils/coerce.js';
import { selectGenericProbeRecipe } from './probe-recipes.js';

export type InvariantSource = 'protocol' | 'generic-protocol' | 'recon' | 'semantic' | 'regression' | 'lead';
export type InvariantProbeType = 'static' | 'unit' | 'fuzz' | 'invariant' | 'fork' | 'manual';

export interface InvariantTarget {
  id: string;
  source: InvariantSource;
  property: string;
  type: string;
  critical: boolean;
  components: string[];
  assets: string[];
  accountingVariables: string[];
  entrypoints: string[];
  expectedProbeType: InvariantProbeType;
  breakSignals: string[];
  leadId?: string;
  /**
   * Roadmap §Phase 4: stable canonical claim id this lead-derived target was
   * derived from (threaded from the lead queue). Lets probes and evidence
   * records join back to canonical_claims in the report.
   */
  claimId?: string;
  discoveryScore?: number;
  scoreBreakdown?: Record<string, number>;
  proofObligations?: Array<{ kind: string; status: string; question: string; evidence?: string }>;
  probeExecutableHint?: string;
  /**
   * Structured, machine-derived predicate selected from the generic recipe
   * library. Turns the target from prose into a triage-ready work item: the
   * hunt becomes "find a reachable in-scope sequence that breaks `shape`
   * because `expectedGuard` is missing/bypassable on that path."
   */
  predicate?: InvariantPredicate;
}

export interface InvariantPredicate {
  /** The recipe/template this predicate was derived from. */
  recipeId: string;
  /** Coarse invariant class (the recipe id doubles as the class label). */
  class: string;
  /** The concrete relation that must hold (trace2inv / Daikon shape). */
  shape: string;
  /** The guard whose ABSENCE on a reachable path is the bug. */
  expectedGuard: string[];
  /** Accounting/state variables this invariant ranges over (from the
   * target's extracted accountingVariables). */
  stateVars: string[];
  /** Hunter-facing negation — what to search for. */
  breakCondition: string;
  /** crytic standard-conformance property ids, when applicable. */
  standardProperties?: string[];
}

export type CandidateLifecycleStage =
  | 'candidate'
  | 'needs-context'
  | 'needs-harness'
  | 'harness-ready'
  | 'reproduced'
  | 'minimized'
  | 'confirmed'
  | 'reportable'
  | 'falsified';

export interface CandidateInvariantLink {
  target: InvariantTarget | null;
  score: number;
  lifecycleStage: CandidateLifecycleStage;
  nextAction: string;
}

interface ReconInvariant {
  property: string;
  type: string;
  components: string[];
  critical: boolean;
}

export interface BuildInvariantTargetsInput {
  protocolMatch?: ProtocolMatch | null;
  reconInvariants?: ReconInvariant[];
  hypotheses?: VulnerabilityHypothesis[];
  profile: CodebaseProfile;
  valueLocations?: string[];
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'invariant';
}

function tokenize(value: string): Set<string> {
  const stop = new Set([
    'the', 'and', 'for', 'with', 'that', 'this', 'must', 'should', 'never', 'cannot',
    'can', 'any', 'all', 'from', 'into', 'then', 'than', 'when', 'where', 'which',
  ]);
  return new Set(value
    .toLowerCase()
    .split(/[^a-z0-9_.$]+/)
    .filter((token) => token.length > 2 && !stop.has(token)));
}

function inferAssets(text: string, valueLocations: string[] = []): string[] {
  const assets = new Set<string>();
  const lower = text.toLowerCase();
  const markers: Array<[RegExp, string]> = [
    [/\beth\b|native value|\bmsg\.value\b/, 'native-asset'],
    [/\berc-?20\b|\btoken\b|safeTransfer|transferFrom/i, 'token'],
    [/\bshare\b|\bshares\b/, 'shares'],
    [/\bcollateral\b/, 'collateral'],
    [/\bdebt\b|\bborrow\b|\bliability\b/, 'debt'],
    [/\breward\b|\bemission\b|\byield\b/, 'rewards'],
    [/\bmessage\b|\bpayload\b|\bnonce\b/, 'message'],
    [/\boracle\b|\bprice\b|\brate\b/, 'oracle-value'],
  ];
  for (const [pattern, asset] of markers) {
    if (pattern.test(lower)) assets.add(asset);
  }
  for (const location of valueLocations) {
    assets.add(location);
    if (/\beth\b|native/i.test(location)) assets.add('native-asset');
    if (/token|erc-?20/i.test(location)) assets.add('token');
  }
  return [...assets].slice(0, 12);
}

function inferAccountingVariables(text: string): string[] {
  const variables = new Set<string>();
  const patterns = [
    /\bbalances?\b/g,
    /\btotal(?:Supply|Assets|Debt|Shares)?\b/g,
    /\bshares?\b/g,
    /\breserves?\b/g,
    /\bliabilit(?:y|ies)\b/g,
    /\bcollateral\b/g,
    /\bdebt\b/g,
    /\bnonce\b/g,
    /\bclaim(?:ed|able)?\b/g,
    /\bdenominator\b/g,
    /\bdivisor\b/g,
    /\bmax(?:Withdraw|Redeem)\b/g,
    /\bpreview(?:Withdraw|Redeem)\b/g,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      variables.add(match[0]);
    }
  }
  return [...variables].slice(0, 16);
}

function inferEntryPoints(text: string, profile: CodebaseProfile): string[] {
  const tokens = tokenize(text);
  const entries = profile.entryPoints
    .filter((entry) => tokens.has(entry.name.toLowerCase()) || /withdraw|redeem|deposit|claim|execute|liquidate|swap|bridge|mint|burn/.test(entry.name.toLowerCase()))
    .map((entry) => `${entry.file}:${entry.name}`);
  return [...new Set(entries)].slice(0, 16);
}

function inferProbeType(text: string, critical: boolean): InvariantProbeType {
  const lower = text.toLowerCase();
  if (/(maxwithdraw|maxredeem|previewwithdraw|previewredeem|preview|view).{0,80}(zero|denominator|divisor|divide|division|muldiv|panic|revert)|((zero|denominator|divisor|divide|division|muldiv|panic).{0,80}(maxwithdraw|maxredeem|previewwithdraw|previewredeem|preview|view))/.test(lower)) return 'unit';
  if (/oracle|price|liquidat|collateral|debt|share|balance|asset|reserve|liabilit|withdraw|redeem/.test(lower)) return 'invariant';
  if (/cross-chain|bridge|message|nonce|replay|payload/.test(lower)) return 'fork';
  if (/rounding|precision|decimal/.test(lower)) return 'fuzz';
  return critical ? 'invariant' : 'static';
}

function inferBreakSignals(text: string): string[] {
  const lower = text.toLowerCase();
  const signals = new Set<string>();
  const add = (pattern: RegExp, value: string): void => {
    if (pattern.test(lower)) signals.add(value);
  };
  add(/external call|reentr|callback|before.*balance|before.*effect/, 'external-control-before-effects');
  add(/balance|liabilit|asset|share|reserve/, 'accounting-drift');
  add(/oracle|price|rate|stale|twap/, 'oracle-boundary');
  add(/nonce|replay|message|payload|execute.*once/, 'replay-or-duplicate-execution');
  add(/owner|role|admin|authority|signer|permission/, 'authority-boundary');
  add(/rounding|precision|decimal|truncat/, 'precision-boundary');
  add(/(maxwithdraw|maxredeem|previewwithdraw|previewredeem|preview|view).{0,80}(zero|denominator|divisor|divide|division|muldiv|panic|revert)|((zero|denominator|divisor|divide|division|muldiv|panic).{0,80}(maxwithdraw|maxredeem|previewwithdraw|previewredeem|preview|view))/, 'view-zero-denominator');
  add(/debt|collateral|liquidat|solvency/, 'solvency-boundary');
  // Recent-hack classes (2026) — see knowledge/exploit-classes.ts. Patterns kept specific so
  // they fire on the class, not generic prose, and only tip recipe selection when the
  // distinctive shape is present (the new recipes carry only these unique signals).
  add(/\.call\(|delegatecall|arbitrary (external )?call|unvalidated (call )?target|call target|approval drain/, 'arbitrary-call-target');
  add(/burn.{0,20}sync|\bsync\(\)|\bskim\(|reserve desync|getreserves|reserve manipulat/, 'reserve-desync');
  add(/cross-chain|bridge message|\bgmp\b|express ?execute|verifyproof|forged (proof|message)|spoofed message|in *== *out|inputs?\s*(!=|≠|<>)\s*outputs?/, 'unvalidated-cross-chain-message');
  add(/uninitiali|frontrun.{0,20}init|\binitializer\b|reinitiali|_disableinitializers|diamondcut/, 'uninitialized-proxy');
  add(/signature[- ]only|ecrecover|eip-?712|verifying key|delta2|forged (proof|signature)|domain separator/, 'signature-only-authorization');
  return [...signals].slice(0, 12);
}

function makeTarget(
  source: InvariantSource,
  property: string,
  type: string,
  critical: boolean,
  components: string[],
  index: number,
  profile: CodebaseProfile,
  valueLocations: string[],
): InvariantTarget {
  const text = [property, type, components.join(' ')].join(' ');
  const breakSignals = inferBreakSignals(text);
  const accountingVariables = inferAccountingVariables(text);
  // Bind a structured predicate from the recipe library, gated by protocol
  // type (e.g. oracle templates never attach to a `naming` protocol).
  const recipe = selectGenericProbeRecipe(text, breakSignals, type);
  return {
    id: `${source}-${slugify(type || property).slice(0, 28)}-${index + 1}`,
    source,
    property,
    type: type || 'unknown',
    critical,
    components: [...new Set(components.filter(Boolean))].slice(0, 12),
    assets: inferAssets(text, valueLocations),
    accountingVariables,
    entrypoints: inferEntryPoints(text, profile),
    expectedProbeType: inferProbeType(text, critical),
    breakSignals,
    predicate: {
      recipeId: recipe.id,
      class: recipe.id,
      shape: recipe.predicateShape,
      expectedGuard: recipe.expectedGuard,
      stateVars: accountingVariables,
      breakCondition: `Find a reachable in-scope call sequence where this does NOT hold: ${recipe.predicateShape}`,
      standardProperties: recipe.standardProperties,
    },
  };
}

export function buildInvariantTargets(input: BuildInvariantTargetsInput): InvariantTarget[] {
  const targets: InvariantTarget[] = [];
  const seen = new Set<string>();
  const valueLocations = input.valueLocations ?? [];

  const push = (
    source: InvariantSource,
    property: string,
    type: string,
    critical: boolean,
    components: string[] = [],
  ): void => {
    const normalized = slugify(property).slice(0, 120);
    if (!normalized || seen.has(normalized)) return;
    seen.add(normalized);
    targets.push(makeTarget(source, property, type, critical, components, targets.length, input.profile, valueLocations));
  };

  for (const property of input.protocolMatch?.entry.invariants ?? []) {
    push('protocol', property, input.protocolMatch?.entry.type ?? 'unknown', true);
  }
  for (const property of input.protocolMatch?.genericEntry?.invariants ?? []) {
    push('generic-protocol', property, input.protocolMatch?.genericEntry?.type ?? input.protocolMatch?.entry.type ?? 'unknown', true);
  }
  for (const invariant of input.reconInvariants ?? []) {
    push('recon', invariant.property, invariant.type, invariant.critical, invariant.components);
  }
  for (const hypothesis of input.hypotheses ?? []) {
    const invariant = hypothesis.pattern.brokenInvariant;
    if (invariant) {
      push('semantic', invariant, hypothesis.pattern.id, hypothesis.confidence >= 0.45, [hypothesis.semanticName, hypothesis.mechanism]);
    }
  }
  for (const regression of input.protocolMatch?.entry.fixRegressionChecks ?? []) {
    // probeIdeas / targets are authored as string[] OR a single delimited
    // string. A bare string spread (`...regression.probeIdeas`) either splits
    // into characters or — for a non-string-non-array value — throws
    // "probeIdeas is not iterable", which aborted the whole audit
    // (polymarket-run1). Coerce to a real array first.
    const probeIdeas = coerceStringArray(regression.probeIdeas);
    const regTargets = coerceStringArray(regression.targets);
    const property = [
      regression.issue,
      regression.lesson,
      regression.attackerObjective,
      ...probeIdeas,
    ].filter(Boolean).join('. ');
    push(
      'regression',
      property,
      'regression-check',
      true,
      [...regTargets, regression.issue],
    );
  }

  return targets
    .sort((a, b) => Number(b.critical) - Number(a.critical) || b.breakSignals.length - a.breakSignals.length)
    .slice(0, 32);
}

function overlapScore(left: string, right: string): number {
  const leftTokens = tokenize(left);
  const rightTokens = tokenize(right);
  if (leftTokens.size === 0 || rightTokens.size === 0) return 0;
  let hits = 0;
  for (const token of leftTokens) {
    if (rightTokens.has(token)) hits++;
  }
  return hits / Math.min(leftTokens.size, rightTokens.size);
}

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
}

function isSelfDerivedLeadTarget(candidate: CandidateV2, target: InvariantTarget): boolean {
  if (target.source !== 'lead' || !target.leadId) return false;
  const candidateLeadPrefix = `cand-${slugify(candidate.id).slice(0, 80)}`;
  return target.leadId === candidateLeadPrefix || target.leadId.startsWith(`${candidateLeadPrefix}-`);
}

export function linkCandidateToInvariant(
  candidate: CandidateV2,
  targets: InvariantTarget[],
): CandidateInvariantLink {
  const candidateText = [
    candidate.type,
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause,
    candidate.invariant,
    candidate.impactAsset,
    candidate.nextProbe,
  ].filter(Boolean).join(' ');

  let best: InvariantTarget | null = null;
  let bestScore = 0;
  for (const target of targets) {
    if (isSelfDerivedLeadTarget(candidate, target)) continue;
    const targetText = [
      target.id,
      target.type,
      target.property,
      target.components.join(' '),
      target.assets.join(' '),
      target.accountingVariables.join(' '),
      target.breakSignals.join(' '),
    ].join(' ');
    let score = overlapScore(candidateText, targetText);
    if (candidate.invariantTargetId && candidate.invariantTargetId === target.id) score += 0.5;
    if (candidate.invariant && overlapScore(candidate.invariant, target.property) > 0.35) score += 0.25;
    score = clamp01(score);
    if (score > bestScore) {
      best = target;
      bestScore = score;
    }
  }

  const hasHarnessProbe = /(poc|foundry|forge|test|fuzz|invariant|harness|simulate|fork)/i.test(candidate.nextProbe);
  const highSeverity = candidate.severityGuess === 'critical' || candidate.severityGuess === 'high';
  const lifecycleStage: CandidateLifecycleStage =
    candidate.status === 'falsified'
      ? 'falsified'
      : candidate.status === 'needs-context'
        ? 'needs-context'
        : hasHarnessProbe && bestScore >= 0.2
          ? 'harness-ready'
          : highSeverity && bestScore >= 0.2
            ? 'needs-harness'
            : 'candidate';

  const nextAction =
    lifecycleStage === 'harness-ready'
      ? `Generate or run a ${best?.expectedProbeType ?? candidate.probeType ?? 'unit'} harness that asserts invariant ${best?.id ?? 'n/a'} breaks.`
      : lifecycleStage === 'needs-harness'
        ? `Write a concrete ${best?.expectedProbeType ?? candidate.probeType ?? 'unit'} probe for invariant ${best?.id ?? 'n/a'}.`
        : lifecycleStage === 'needs-context'
          ? 'Load the missing deployment/runtime context before promotion.'
          : lifecycleStage === 'falsified'
            ? 'Do not promote unless new evidence invalidates the falsification.'
            : 'Deepen the trace until it maps to an invariant and executable probe.';

  return {
    target: bestScore >= 0.12 ? best : null,
    score: Number(bestScore.toFixed(3)),
    lifecycleStage,
    nextAction,
  };
}

export function enrichCandidatesWithInvariantLinks(
  candidates: CandidateV2[],
  targets: InvariantTarget[],
): CandidateV2[] {
  return candidates.map((candidate) => {
    const link = linkCandidateToInvariant(candidate, targets);
    const authoredLiveTarget = candidate.invariantTargetId
      ? targets.find((target) => target.id === candidate.invariantTargetId)
      : undefined;
    if (!link.target) {
      return {
        ...candidate,
        invariantScore: link.score,
        lifecycleStage: link.lifecycleStage,
        nextAction: link.nextAction,
      };
    }
    // An invariant id and its rendered property are one canonical identity.
    // Never retain an authored/live id while copying text from a different
    // semantic rematch: that poisoned claim fingerprints and duplicate gates.
    if (authoredLiveTarget) {
      return {
        ...candidate,
        invariantTargetId: authoredLiveTarget.id,
        invariantTarget: authoredLiveTarget.property,
        invariantScore: link.score,
        lifecycleStage: link.lifecycleStage,
        nextAction: link.nextAction,
      };
    }
    // Preserve an unknown model-authored pair as provenance. A live rematch
    // may guide lifecycle scoring, but cannot silently rewrite half the pair.
    if (candidate.invariantTargetId) {
      return {
        ...candidate,
        invariantScore: link.score,
        lifecycleStage: link.lifecycleStage,
        nextAction: link.nextAction,
      };
    }
    return {
      ...candidate,
      invariantTargetId: link.target.id,
      invariantTarget: link.target.property,
      invariantScore: link.score,
      lifecycleStage: link.lifecycleStage,
      nextAction: link.nextAction,
    };
  });
}

/**
 * Post-canonicalization representative re-annotation (roadmap §Phase 4
 * rework, release-blocker fix). Runs AFTER the single canonicalization
 * boundary against the FINAL invariant target set (including lead-derived
 * targets) so representatives get lead-aware lifecycle/score/next-action
 * guidance WITHOUT that feedback influencing claim identity: fingerprints
 * and claimIds were frozen at the boundary, and nothing here may feed back
 * into them.
 *
 * Provisional-target staleness fix: a representative whose invariantTargetId
 * (pipeline- or model-assigned) is ABSENT from the final target set holds a
 * stale reference; it is re-linked to the best live target when one exists.
 * Model-emitted ids with no live link are left untouched (they are
 * model provenance, not pipeline-provisional state).
 */
export function reannotateClaimRepresentatives(
  claims: CanonicalDiscoveryClaim[],
  targets: InvariantTarget[],
): void {
  const liveTargetIds = new Set(targets.map((target) => target.id));
  const liveTargets = new Map(targets.map((target) => [target.id, target]));
  for (const claim of claims) {
    const candidate = claim.candidate;
    const link = linkCandidateToInvariant(candidate, targets);
    candidate.invariantScore = link.score;
    candidate.lifecycleStage = link.lifecycleStage;
    candidate.nextAction = link.nextAction;
    if (candidate.invariantTargetId && liveTargetIds.has(candidate.invariantTargetId)) {
      candidate.invariantTarget = liveTargets.get(candidate.invariantTargetId)!.property;
      continue; // live reference — keep the canonical pair
    }
    if (link.target) {
      candidate.invariantTargetId = link.target.id;
      candidate.invariantTarget = link.target.property;
    }
  }
}
