import type { CandidateV2 } from '../agents/coordinator.js';
import {
  buildCallResolutionIndex,
  resolveCallEdgeTargets,
  type CallResolutionIndex,
} from '../context/relational/call-resolution.js';
import type { InvariantTarget, InvariantProbeType } from '../invariants/targets.js';
import type { ClaimPolicyReduction } from './canonical-claims.js';
import type { AuditContext, FindingV2, RelationalGraph, RelationalNode } from '../types/index.js';
import { envPositiveInt } from '../utils/env.js';

export type LeadSource =
  | 'hunter-candidate'
  | 'guard-asymmetry'
  | 'liability-omission'
  | 'value-movement-guard'
  | 'state-machine-transition'
  | 'signature-replay'
  | 'oracle-settlement'
  | 'callback-value-composite'
  | 'approval-drain'
  | 'semantic-depth'
  | 'slot-graph';

export type LeadLifecycle =
  | 'open'
  | 'needs-proof'
  | 'needs-context'
  | 'under-assessment'
  | 'annotated-known-risk';

export type ProofObligationKind =
  | 'actor-control'
  | 'path-feasibility'
  | 'guard-dominance'
  | 'value-movement'
  | 'invariant-break'
  | 'state-setup'
  | 'state-transition'
  | 'signature-validity'
  | 'digest-binding'
  | 'single-use-state'
  | 'path-parity'
  | 'cross-path-reuse'
  | 'oracle-source'
  | 'freshness-finality'
  | 'settlement-coupling'
  | 'manipulation-window'
  | 'callback-boundary'
  | 'callback-control'
  | 'post-call-consumption'
  | 'inline-guard-review'
  | 'runtime-context'
  | 'duplicate-or-known-issue-check';

export interface ProofObligation {
  kind: ProofObligationKind;
  status: 'unchecked' | 'partially-supported' | 'blocked';
  question: string;
  evidence?: string;
}

export interface LeadQueueEntry {
  id: string;
  source: LeadSource;
  lifecycle: LeadLifecycle;
  severityGuess?: string;
  confidence: number;
  file: string;
  function?: string;
  hypothesis: string;
  evidence: string;
  nextProbe: string;
  rootCause?: string;
  invariant?: string;
  invariantTargetId?: string;
  actor?: string;
  impactAsset?: string;
  runtimeDependency?: string;
  duplicateRisk?: string;
  /** Roadmap §Phase 4: stable canonical claim id for candidate-sourced leads. */
  claimId?: string;
  proofObligations: ProofObligation[];
  discoveryScore?: number;
  scoreBreakdown?: Record<string, number>;
  sourceRef?: Record<string, unknown>;
}

/** Mark durable candidate leads whose canonical claim entered falsification. */
export function synchronizeLeadAssessmentLifecycle(
  entries: LeadQueueEntry[],
  assessmentFindings: readonly FindingV2[],
): void {
  const assessedClaimIds = new Set(
    assessmentFindings.map((finding) => finding.claimId).filter((id): id is string => Boolean(id)),
  );
  const assessedCandidateIds = new Set(
    assessmentFindings.map((finding) => finding.originalFindingId).filter((id): id is string => Boolean(id)),
  );
  for (const entry of entries) {
    if ((entry.claimId && assessedClaimIds.has(entry.claimId)) ||
        (entry.source === 'hunter-candidate' &&
          typeof entry.sourceRef?.candidateId === 'string' &&
          assessedCandidateIds.has(entry.sourceRef.candidateId))) {
      entry.lifecycle = 'under-assessment';
    }
  }
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'lead';
}

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
}

function lifecycleForCandidate(candidate: CandidateV2, claimPolicy?: ClaimPolicyReduction): LeadLifecycle {
  // The known-risk gate consults the CLAIM-LEVEL reduction (release-blocker
  // fix): a merged-out contributor's authoritative notABug/audit-rediscovery
  // match annotates the lead even when the representative is clean.
  if (candidate.auditRediscoveryMatch || candidate.notABugRuleMatch || claimPolicy?.anyAuthoritativeKnownRisk) {
    return 'annotated-known-risk';
  }
  if (candidate.status === 'needs-context') return 'needs-context';
  return candidate.status === 'needs-poc' ? 'needs-proof' : 'open';
}

function severityConfidence(severity?: string): number {
  if (severity === 'critical') return 0.9;
  if (severity === 'high') return 0.78;
  if (severity === 'medium') return 0.62;
  if (severity === 'low') return 0.35;
  return 0.5;
}

function proofSupportScore(obligations: ProofObligation[]): number {
  if (obligations.length === 0) return 0;
  const partial = obligations.filter((obligation) => obligation.status === 'partially-supported').length;
  const blocked = obligations.filter((obligation) => obligation.status === 'blocked').length;
  return clamp01((partial / obligations.length) - (blocked * 0.15));
}

function impactSpecificity(entry: LeadQueueEntry): number {
  const text = `${entry.hypothesis} ${entry.evidence} ${entry.invariant ?? ''}`.toLowerCase();
  let score = 0;
  if (/transfer|withdraw|redeem|mint|burn|payout|collateral|asset|fee|balance|share|debt|liabil|settlement/.test(text)) score += 0.45;
  if (/third-party|protocol|user|victim|approval|custody|insolven|wrong payout|unbacked/.test(text)) score += 0.25;
  if (entry.impactAsset) score += 0.2;
  if (entry.proofObligations.some((obligation) => obligation.kind === 'value-movement' && obligation.status === 'partially-supported')) score += 0.1;
  return clamp01(score);
}

function pathSpecificity(entry: LeadQueueEntry): number {
  let score = 0;
  if (entry.file) score += 0.25;
  if (entry.function) score += 0.25;
  if (/line|@|:/.test(JSON.stringify(entry.sourceRef ?? {}))) score += 0.15;
  if (entry.proofObligations.some((obligation) => obligation.kind === 'path-feasibility' && obligation.status === 'partially-supported')) score += 0.2;
  if (entry.proofObligations.some((obligation) => obligation.kind === 'inline-guard-review')) score += 0.05;
  return clamp01(score);
}

function probeReadiness(entry: LeadQueueEntry): number {
  let score = 0.25;
  if (entry.nextProbe.length > 40) score += 0.25;
  if (entry.invariant) score += 0.2;
  if (entry.invariantTargetId) score += 0.1;
  if (entry.runtimeDependency) score -= 0.1;
  return clamp01(score);
}

function discoveryBreakdown(entry: LeadQueueEntry): Record<string, number> {
  const severity = severityConfidence(entry.severityGuess);
  const sourceConfidence = clamp01(entry.confidence);
  const proofSupport = proofSupportScore(entry.proofObligations);
  const impact = impactSpecificity(entry);
  const path = pathSpecificity(entry);
  const probe = probeReadiness(entry);
  const novelty = entry.lifecycle === 'annotated-known-risk' || entry.duplicateRisk ? 0.15 : 0.65;
  return {
    severity,
    sourceConfidence,
    proofSupport,
    impact,
    path,
    probe,
    novelty,
  };
}

function discoveryScore(entry: LeadQueueEntry): number {
  const b = discoveryBreakdown(entry);
  return clamp01(
    b.severity * 0.2 +
    b.sourceConfidence * 0.2 +
    b.proofSupport * 0.2 +
    b.impact * 0.15 +
    b.path * 0.1 +
    b.probe * 0.1 +
    b.novelty * 0.05,
  );
}

function withDiscoveryScore(entry: LeadQueueEntry): LeadQueueEntry {
  const scoreBreakdown = discoveryBreakdown(entry);
  return { ...entry, scoreBreakdown, discoveryScore: discoveryScore(entry) };
}

function candidateObligations(candidate: CandidateV2, claimPolicy?: ClaimPolicyReduction): ProofObligation[] {
  const obligations: ProofObligation[] = [
    {
      kind: 'path-feasibility',
      status: candidate.lines || candidate.function ? 'partially-supported' : 'unchecked',
      question: 'Show a concrete reachable entrypoint-to-sink path in implementation code.',
      evidence: candidate.function ? `candidate function: ${candidate.function}` : undefined,
    },
    {
      kind: 'actor-control',
      status: candidate.actor || candidate.controlledVariables?.length ? 'partially-supported' : 'unchecked',
      question: 'Identify the actor and caller-controlled inputs/state needed to drive the path.',
      evidence: candidate.actor ?? candidate.controlledVariables?.join(', '),
    },
    {
      kind: 'invariant-break',
      status: candidate.invariant || candidate.invariantTargetId ? 'partially-supported' : 'unchecked',
      question: 'State the invariant that is broken and the observable condition proving the break.',
      evidence: candidate.invariant ?? candidate.invariantTargetId,
    },
    {
      kind: 'value-movement',
      status: candidate.impactAsset ? 'partially-supported' : 'unchecked',
      question: 'Tie the candidate to asset movement, privilege movement, liability drift, or durable protocol disruption.',
      evidence: candidate.impactAsset,
    },
  ];
  // Runtime blockers reduce to the CLAIM level (release-blocker fix): a
  // contributor's runtimeDependency blocks the lead even when the
  // representative carries none.
  const runtimeDependencies = claimPolicy?.runtimeDependencies.length
    ? claimPolicy.runtimeDependencies
    : candidate.runtimeDependency
      ? [candidate.runtimeDependency]
      : [];
  for (const dependency of runtimeDependencies) {
    obligations.push({
      kind: 'runtime-context',
      status: 'blocked',
      question: 'Resolve the external runtime dependency before reportability.',
      evidence: dependency,
    });
  }
  const claimKnownRiskEvidence = claimPolicy?.anyAuthoritativeKnownRisk
    ? `claim contributor(s) ${claimPolicy.knownRiskContributorIds.join(', ')} matched ${claimPolicy.knownRiskKinds.join('/')}`
    : undefined;
  if (candidate.auditRediscoveryMatch || candidate.notABugRuleMatch || candidate.duplicateRisk || claimPolicy?.anyAuthoritativeKnownRisk) {
    obligations.push({
      kind: 'duplicate-or-known-issue-check',
      status: 'blocked',
      question: 'Distinguish this lead from documented design, historical exploit, prior audit issue, or bounty exclusion.',
      evidence: candidate.duplicateRisk ?? candidate.auditRediscoveryMatch?.matchedClass ?? candidate.notABugRuleMatch?.ruleId ?? claimKnownRiskEvidence,
    });
  }
  return obligations;
}

function inlineGuardEvidence(
  guards: Array<{ line: number; kind: string; condition: string; matchedMissingGuards?: string[] }> | undefined,
): string | undefined {
  if (!guards || guards.length === 0) return undefined;
  return guards
    .slice(0, 4)
    .map((guard) => `${guard.kind}@${guard.line}: ${guard.condition}${guard.matchedMissingGuards?.length ? ` matches [${guard.matchedMissingGuards.join(', ')}]` : ''}`)
    .join(' | ');
}

function evidenceObligations(
  missing: string[] | undefined,
  safe: string[] | undefined,
  intended: string[] | undefined,
): ProofObligation[] {
  const out: ProofObligation[] = [];
  for (const item of (missing ?? []).slice(0, 4)) {
    if (item) out.push({ kind: 'runtime-context', status: 'unchecked', question: `Resolve missing evidence: ${item}` });
  }
  for (const item of (safe ?? []).slice(0, 4)) {
    if (item) out.push({ kind: 'duplicate-or-known-issue-check', status: 'partially-supported', question: `Check potential safe evidence before escalation: ${item}` });
  }
  for (const item of (intended ?? []).slice(0, 3)) {
    if (item) out.push({ kind: 'duplicate-or-known-issue-check', status: 'unchecked', question: `Check intended-design explanation: ${item}` });
  }
  return out;
}

function semanticText(node: RelationalNode): string {
  const summary = node.semanticSummary;
  return [
    node.id,
    node.name,
    node.signature ?? '',
    ...(node.reads ?? []),
    ...(node.writes ?? []),
    ...(node.calls ?? []),
    ...(node.requires ?? []),
    ...(summary?.operations ?? []).map((operation) => [
      operation.kind,
      operation.target ?? '',
      operation.method ?? '',
      operation.expression ?? '',
      operation.valueExpression ?? '',
      operation.taintSources?.join(',') ?? '',
      operation.writes?.join(',') ?? '',
    ].join(':')),
    ...(summary?.stateTransitions ?? []).map((transition) => `${transition.variable}->${transition.to ?? '?'}`),
  ].join(' ');
}

function semanticAttackerReachable(node: RelationalNode): boolean {
  return node.visibility === 'public' || node.visibility === 'external' || node.visibility === 'unknown' || !node.visibility;
}

function semanticReadOnly(node: RelationalNode): boolean {
  const mutability = (node.mutability ?? '').toLowerCase();
  return mutability.includes('view') || mutability.includes('pure');
}

function semanticHasGuard(node: RelationalNode): boolean {
  return (
    (node.modifiers ?? []).length > 0 ||
    (node.requires ?? []).length > 0 ||
    (node.semanticSummary?.guards ?? []).length > 0
  );
}

function semanticOperationDominatedByGuard(node: RelationalNode, operationId: string): boolean {
  return (node.semanticSummary?.guards ?? []).some((guard) => guard.dominatesOperationIds?.includes(operationId));
}

function semanticSourceLine(node: RelationalNode): number | undefined {
  return node.semanticSummary?.operations?.find((operation) => operation.line)?.line ?? node.line;
}

function semanticLineRef(file: string, line: number | undefined): string {
  return line ? `${file}:${line}` : file;
}

function semanticOperationImpactText(
  operation: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>[number],
): string {
  return [
    operation.movement?.sink,
    operation.movement?.method,
    operation.target,
    operation.receiver,
    operation.method,
    operation.expression,
    operation.valueExpression,
    operation.writes?.join(', '),
  ].filter(Boolean).join(' ');
}

function semanticOperationsWithImpact(node: RelationalNode): NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']> {
  return (node.semanticSummary?.operations ?? []).filter((operation) =>
    Boolean(operation.movement) ||
    operation.kind === 'transition' ||
    operation.callType === 'delegatecall' ||
    operation.irType === 'LowLevelCall' ||
    /(nonce|used|filled|cancel|settle|resolve|payout|claim|withdraw|redeem|mint|burn|transfer|approval|allowance|owner|admin|role)/i.test(semanticOperationImpactText(operation)),
  );
}

function resolveSemanticCallees(
  graph: RelationalGraph,
  root: RelationalNode,
  index: CallResolutionIndex,
  maxDepth = 2,
  maxNodes = 8,
): RelationalNode[] {
  const out: RelationalNode[] = [];
  const visited = new Set<string>([root.id]);
  let frontier = new Set<string>([root.id]);
  for (let depth = 0; depth < maxDepth && frontier.size > 0; depth++) {
    const next = new Set<string>();
    for (const sourceId of frontier) {
      for (const edge of graph.edges) {
        if (edge.kind !== 'calls' || edge.from !== sourceId) continue;
        for (const targetId of resolveCallEdgeTargets(edge, index).targets) {
          const target = graph.nodes.get(targetId);
          if (!target || target.kind !== 'function' || visited.has(target.id)) continue;
          visited.add(target.id);
          next.add(target.id);
          out.push(target);
          if (out.length >= maxNodes) return out;
        }
      }
    }
    frontier = next;
  }
  return out;
}

function publicCallersOf(
  graph: RelationalGraph,
  index: CallResolutionIndex,
  calleeIds: Set<string>,
  rootId: string,
): string[] {
  const callers = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.kind !== 'calls' || edge.from === rootId) continue;
    const targets = resolveCallEdgeTargets(edge, index).targets;
    if (!targets.some((target) => calleeIds.has(target))) continue;
    const caller = graph.nodes.get(edge.from);
    if (!caller || caller.kind !== 'function' || !semanticAttackerReachable(caller)) continue;
    callers.add(`${caller.file}:${caller.signature ?? caller.name}`);
  }
  return [...callers].slice(0, 6);
}

function siblingTransitionWriters(graph: RelationalGraph, root: RelationalNode, variable: string): string[] {
  const writers = new Set<string>();
  for (const node of graph.nodes.values()) {
    if (node.id === root.id || node.kind !== 'function' || !semanticAttackerReachable(node)) continue;
    const writesVariable =
      (node.writes ?? []).includes(variable) ||
      (node.semanticSummary?.stateTransitions ?? []).some((transition) => transition.variable === variable);
    if (writesVariable) writers.add(`${node.file}:${node.signature ?? node.name}`);
  }
  return [...writers].slice(0, 6);
}

function semanticInterproceduralFacts(
  graph: RelationalGraph,
  root: RelationalNode,
  index: CallResolutionIndex,
): {
  callees: RelationalNode[];
  operations: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>;
  hasInternalVerifier: boolean;
  hasNonceConsumption: boolean;
  hasValueMovement: boolean;
  hasStateTransition: boolean;
  alternatePublicCallers: string[];
} {
  const callees = resolveSemanticCallees(graph, root, index);
  const operations = callees.flatMap(semanticOperationsWithImpact).slice(0, 32);
  const joined = [
    ...callees.map((callee) => semanticText(callee)),
    ...operations.map(semanticOperationImpactText),
  ].join(' ');
  return {
    callees,
    operations,
    hasInternalVerifier: /(verify|signature|signer|digest|ecrecover|isvalidsignature|authorization|permit|witness)/i.test(joined),
    hasNonceConsumption: /(nonce|used|filled|cancel|executed|salt|deadline|expiry|expiration)/i.test(joined),
    hasValueMovement: operations.some((operation) => operation.movement) || /(transfer|transferfrom|mint|burn|withdraw|redeem|claim|payout|fee|collateral|asset|share)/i.test(joined),
    hasStateTransition: operations.some((operation) => operation.kind === 'transition') || /(state|status|phase|settled|resolved|finalized|paused|locked|claimed)/i.test(joined),
    alternatePublicCallers: publicCallersOf(graph, index, new Set(callees.map((callee) => callee.id)), root.id),
  };
}

function buildSemanticDepthLeads(graph: RelationalGraph | undefined): LeadQueueEntry[] {
  if (!graph?.semanticStats || graph.semanticStats.functions === 0) return [];
  const entries: LeadQueueEntry[] = [];
  const callResolutionIndex = buildCallResolutionIndex(graph);
  const seen = new Set<string>();
  const add = (entry: LeadQueueEntry): void => {
    const key = `${entry.source}:${entry.file}:${entry.function ?? ''}:${entry.hypothesis}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push(entry);
  };

  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.semanticSummary) continue;
    if (!semanticAttackerReachable(node) || semanticReadOnly(node)) continue;
    const text = semanticText(node);
    const functionName = node.signature ?? node.name;

    for (const operation of node.semanticSummary.operations ?? []) {
      if (operation.kind !== 'call') continue;
      const movement = operation.movement;
      const tainted = (operation.taintSources ?? []).length > 0;
      const lowLevel = operation.callType === 'delegatecall' || operation.callType === 'external' || operation.irType === 'LowLevelCall';
      const guardDominates = semanticOperationDominatedByGuard(node, operation.id);
      if (!movement && !(tainted && lowLevel)) continue;
      if (guardDominates && !tainted) continue;
      const score = clamp01(
        0.52 +
        (movement ? 0.12 : 0) +
        (tainted ? 0.16 : 0) +
        (lowLevel ? 0.08 : 0) +
        (!semanticHasGuard(node) ? 0.08 : 0) -
        (guardDominates ? 0.08 : 0),
      );
      if (score < 0.58) continue;
      const line = operation.line ?? semanticSourceLine(node);
      const impactEvidence = movement ? `${movement.kind}:${movement.sink}` : (operation.target ?? operation.method);
      const hasSingleUseSignal = /(nonce|used|filled|cancel|executed|deadline|expiry|order|signature|permit)/i.test(text);
      add({
        id: `semantic-call-${slugify(`${node.file}-${functionName}-${operation.target ?? operation.id}`).slice(0, 96)}`,
        source: 'semantic-depth',
        lifecycle: 'needs-proof',
        severityGuess: score >= 0.75 ? 'high' : 'medium',
        confidence: score,
        file: node.file,
        function: functionName,
        hypothesis: movement
          ? `${functionName} reaches semantic value movement ${movement.kind}:${movement.sink}${tainted ? ` with tainted source(s) ${operation.taintSources?.join(', ')}` : ''}.`
          : `${functionName} reaches semantic external dispatch ${operation.target ?? operation.method ?? operation.id}${tainted ? ` with tainted source(s) ${operation.taintSources?.join(', ')}` : ''}.`,
        evidence: `SlithIR semantic operation ${operation.id} at ${semanticLineRef(node.file, line)}. This is a lead only; semantic facts are not confirmation.`,
        nextProbe: 'Materialize a lead-only unit/fork/invariant probe that proves path feasibility, guard dominance or bypass, value movement, cross-path reuse, and single-use state before any confirmation claim.',
        rootCause: movement ? 'semantic value movement requiring proof' : 'semantic attacker-controlled external dispatch requiring proof',
        invariant: 'Semantic value/call paths must be reachable only through intended guards, must not move unauthorized value, and must not be reusable across weaker paths or stale single-use state.',
        proofObligations: [
          { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove an unprivileged actor can reach this exact semantic operation with useful inputs.', evidence: semanticLineRef(node.file, line) },
          { kind: 'guard-dominance', status: guardDominates ? 'unchecked' : 'partially-supported', question: 'Prove whether a modifier, require, allowlist, self-only check, or phase guard dominates the exact operation.', evidence: guardDominates ? 'Semantic guard dominance exists; verify semantic equivalence.' : 'No semantic guard dominance recorded for this operation.' },
          { kind: 'value-movement', status: movement ? 'partially-supported' : 'unchecked', question: 'Tie the operation to concrete asset movement, approval spending, settlement payout, authority movement, or durable accounting impact.', evidence: impactEvidence },
          { kind: 'cross-path-reuse', status: 'unchecked', question: 'Prove the same sink/callee cannot be reached from another public path with weaker preconditions.' },
          { kind: 'single-use-state', status: hasSingleUseSignal ? 'partially-supported' : 'unchecked', question: 'If nonce/order/terminal state is involved, prove it is consumed before value effects and shared across all entry paths.', evidence: hasSingleUseSignal ? 'nonce/order/deadline-like signal in semantic text' : undefined },
          { kind: 'actor-control', status: tainted ? 'partially-supported' : 'unchecked', question: 'Identify whether target, selector, receiver, amount, asset, or state write is attacker-controlled.', evidence: operation.taintSources?.join(', ') },
        ],
        sourceRef: { semantic: 'operation', operationId: operation.id, line, nodeId: node.id },
      });
    }

    for (const transition of node.semanticSummary.stateTransitions ?? []) {
      const transitionText = `${transition.variable} ${transition.to ?? ''} ${text}`;
      const securityRelevant =
        /(state|status|phase|stage|mode|resolved|finalized|settled|paused|locked|closed|initialized|active|flag|dispute|challenge|claimed|nonce|order|used|filled|cancel)/i.test(transition.variable) ||
        /(settle|resolve|redeem|payout|withdraw|claim|mint|burn|fee|collateral|asset|share|oracle|dispute)/i.test(transitionText);
      if (!securityRelevant) continue;
      const guarded = (transition.guardOperationIds ?? []).length > 0;
      const hasMovement = (node.semanticSummary.operations ?? []).some((operation) => operation.movement);
      const score = clamp01(0.5 + (!guarded ? 0.13 : 0) + (hasMovement ? 0.12 : 0) + (!semanticHasGuard(node) ? 0.07 : 0));
      if (score < 0.58) continue;
      const siblingWriters = siblingTransitionWriters(graph, node, transition.variable);
      const line = transition.line ?? semanticSourceLine(node);
      add({
        id: `semantic-transition-${slugify(`${node.file}-${functionName}-${transition.variable}`).slice(0, 96)}`,
        source: 'semantic-depth',
        lifecycle: 'needs-proof',
        severityGuess: score >= 0.75 ? 'high' : 'medium',
        confidence: score,
        file: node.file,
        function: functionName,
        hypothesis: `${functionName} writes semantic state transition ${transition.variable}${transition.to ? ` -> ${transition.to}` : ''}.`,
        evidence: `SlithIR semantic transition at ${semanticLineRef(node.file, line)}. This is a lead only; semantic facts are not confirmation.`,
        nextProbe: 'Materialize a lead-only state/value probe that proves path feasibility, guard dominance, downstream value movement, cross-path reuse of the transition, and single-use/terminal-state consumption.',
        rootCause: 'semantic state transition requiring proof',
        invariant: 'Security-relevant state transitions must be guard dominated, monotonic or single-use where required, and must not unlock value through alternate weaker paths.',
        proofObligations: [
          { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove an unprivileged actor can reach this transition with useful inputs.', evidence: semanticLineRef(node.file, line) },
          { kind: 'guard-dominance', status: guarded ? 'unchecked' : 'partially-supported', question: 'Prove whether phase/role/finality guards dominate the transition write.', evidence: guarded ? `Guard ids: ${transition.guardOperationIds?.join(', ')}` : 'No semantic guard dominance recorded for transition.' },
          { kind: 'value-movement', status: hasMovement ? 'partially-supported' : 'unchecked', question: 'Tie the transition to payout, redemption, withdrawal, mint/burn, fee, oracle settlement, authority, or durable protocol disruption.' },
          { kind: 'cross-path-reuse', status: siblingWriters.length ? 'partially-supported' : 'unchecked', question: 'Prove alternate public transition paths cannot reuse or bypass this state assumption.', evidence: siblingWriters.join(' | ') || undefined },
          { kind: 'single-use-state', status: /(nonce|order|used|filled|cancel|executed|claimed|settled|finalized|closed|initialized)/i.test(transition.variable) ? 'partially-supported' : 'unchecked', question: 'Prove terminal/single-use state cannot be repeated, reset, or consumed after value effects.', evidence: transition.variable },
        ],
        sourceRef: { semantic: 'transition', variable: transition.variable, line, nodeId: node.id },
      });
    }

    const interprocedural = semanticInterproceduralFacts(graph, node, callResolutionIndex);
    if (interprocedural.callees.length === 0 || interprocedural.operations.length === 0) continue;
    const hasRootSignatureSignal = /(signature|signer|digest|permit|authorization|witness|order|nonce)/i.test(text);
    const hasRootValueSignal = /(fill|match|execute|settle|resolve|withdraw|redeem|claim|transfer|mint|burn|fee|collateral|asset|share)/i.test(text);
    const interesting =
      (hasRootSignatureSignal && (interprocedural.hasNonceConsumption || interprocedural.hasValueMovement)) ||
      (hasRootValueSignal && (interprocedural.hasValueMovement || interprocedural.hasStateTransition)) ||
      (interprocedural.hasInternalVerifier && interprocedural.hasValueMovement);
    if (!interesting) continue;
    const score = clamp01(
      0.54 +
      (interprocedural.hasValueMovement ? 0.12 : 0) +
      (interprocedural.hasNonceConsumption ? 0.1 : 0) +
      (interprocedural.hasInternalVerifier ? 0.08 : 0) +
      (interprocedural.hasStateTransition ? 0.06 : 0),
    );
    if (score < 0.58) continue;
    const relatedHints = interprocedural.callees
      .slice(0, 4)
      .map((callee) => `${callee.file}:${callee.signature ?? callee.name}`);
    add({
      id: `semantic-chain-${slugify(`${node.file}-${functionName}-${interprocedural.callees.map((callee) => callee.name).join('-')}`).slice(0, 96)}`,
      source: 'semantic-depth',
      lifecycle: 'needs-proof',
      severityGuess: score >= 0.75 ? 'high' : 'medium',
      confidence: score,
      file: node.file,
      function: functionName,
      hypothesis:
        `${functionName} composes into semantic callee(s) ${interprocedural.callees.map((callee) => callee.name).join(', ')} ` +
        `with ${interprocedural.hasInternalVerifier ? 'internal verifier/signature logic, ' : ''}` +
        `${interprocedural.hasNonceConsumption ? 'nonce/order consumption, ' : ''}` +
        `${interprocedural.hasValueMovement ? 'value movement, ' : ''}` +
        `${interprocedural.hasStateTransition ? 'state transition, ' : ''}` +
        'across a bounded call chain.',
      evidence: `Semantic call-chain hints: ${relatedHints.join(' | ')}. This is a lead only; semantic facts are not confirmation.`,
      nextProbe: 'Materialize a lead-only call-chain probe that proves caller/callee path feasibility, guard dominance, value movement, cross-path reuse, and single-use nonce/order/terminal-state handling.',
      rootCause: 'semantic cross-path call-chain requiring proof',
      invariant: 'Caller and callee guard, nonce, phase, and value semantics must compose across all public paths without weaker-path reuse.',
      proofObligations: [
        { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove an unprivileged actor can execute the caller and reach the listed semantic callee chain.', evidence: relatedHints.join(' | ') },
        { kind: 'guard-dominance', status: 'unchecked', question: 'Prove caller guards and callee guards compose, with no weaker alternate public caller.' },
        { kind: 'value-movement', status: interprocedural.hasValueMovement ? 'partially-supported' : 'unchecked', question: 'Tie callee effects to transfer, mint/burn, claim, payout, fee, collateral, approval, authority, or durable accounting impact.', evidence: interprocedural.operations.map(semanticOperationImpactText).filter(Boolean).slice(0, 5).join(', ') },
        { kind: 'cross-path-reuse', status: interprocedural.alternatePublicCallers.length ? 'partially-supported' : 'unchecked', question: 'Prove another public function cannot call the same verifier/effect callee with weaker preconditions.', evidence: interprocedural.alternatePublicCallers.join(' | ') || undefined },
        { kind: 'single-use-state', status: interprocedural.hasNonceConsumption ? 'partially-supported' : 'unchecked', question: 'If signatures/orders/nonces or terminal states are involved, prove single-use state is consumed before all value effects and shared across all entry paths.', evidence: interprocedural.hasNonceConsumption ? 'nonce/order-like callee operation observed' : undefined },
      ],
      sourceRef: { semantic: 'call-chain', callees: relatedHints, nodeId: node.id },
    });
  }

  return entries;
}

function fromCandidate(candidate: CandidateV2, claimId?: string, claimPolicy?: ClaimPolicyReduction): LeadQueueEntry | null {
  const lowConcreteDiscovery = isConcreteLowSeverityDiscovery(candidate);
  if (!['critical', 'high', 'medium'].includes(candidate.severityGuess ?? '') && !lowConcreteDiscovery) return null;
  const claimKnownRiskNote = !candidate.auditRediscoveryMatch && !candidate.notABugRuleMatch && claimPolicy?.anyAuthoritativeKnownRisk
    ? `claim contributor(s) ${claimPolicy.knownRiskContributorIds.join(', ')} matched ${claimPolicy.knownRiskKinds.join('/')}`
    : undefined;
  return {
    id: `cand-${slugify(candidate.id).slice(0, 80)}`,
    source: 'hunter-candidate',
    lifecycle: lifecycleForCandidate(candidate, claimPolicy),
    severityGuess: candidate.severityGuess,
    confidence: clamp01(severityConfidence(candidate.severityGuess) + (candidate.invariantScore ?? 0) * 0.1 + (lowConcreteDiscovery ? 0.18 : 0)),
    file: candidate.file,
    function: candidate.function,
    hypothesis: candidate.hypothesis,
    evidence: candidate.evidence,
    nextProbe: candidate.nextProbe,
    rootCause: candidate.rootCause,
    invariant: candidate.invariant,
    invariantTargetId: candidate.invariantTargetId,
    actor: candidate.actor,
    impactAsset: candidate.impactAsset,
    runtimeDependency: candidate.runtimeDependency,
    // The representative's own known-risk/duplicate note PLUS the
    // claim-level note — a merge annotation must not hide a contributor's
    // authoritative known-risk match.
    duplicateRisk: [
      candidate.duplicateRisk ?? candidate.auditRediscoveryMatch?.matchedClass ?? candidate.notABugRuleMatch?.ruleId,
      claimKnownRiskNote,
    ].filter(Boolean).join(' ') || undefined,
    claimId,
    proofObligations: candidateObligations(candidate, claimPolicy),
    sourceRef: {
      candidateId: candidate.id,
      hunter: candidate.hunter,
      round: candidate.round,
      batch: candidate.batch,
      status: candidate.status,
    },
  };
}

function isConcreteLowSeverityDiscovery(candidate: CandidateV2): boolean {
  const text = [
    candidate.type,
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause,
    candidate.invariant,
    candidate.nextProbe,
  ].filter(Boolean).join(' ').toLowerCase();
  return Boolean(candidate.file) &&
    Boolean(candidate.function || candidate.lines) &&
    /(test|poc|fuzz|invariant|forge|foundry|hardhat|simulate|assert|reproduce|expectrevert)/i.test(candidate.nextProbe) &&
    (
      /(zero|0|empty).{0,40}(denominator|divisor)|denominator.{0,40}(zero|0)|divide[- ]?by[- ]?zero|division by zero|panic\(0x12\)/i.test(text) ||
      /(round|precision|scale|decimal|muldiv|truncate|cast|uint\d+|int\d+)/i.test(text)
    );
}

export function buildLeadQueue(
  context: AuditContext,
  candidates: CandidateV2[],
  /** Roadmap §Phase 4: candidate id → canonical claimId (from the single
   * canonicalization boundary), stamped onto candidate-sourced leads. */
  claimIds?: ReadonlyMap<string, string>,
  /** Roadmap §Phase 4 (release-blocker fix): candidate id → claim-level
   * policy reduction. The known-risk and runtime-blocker gates consult the
   * CLAIM reduction, not just the representative candidate. */
  claimPolicies?: ReadonlyMap<string, ClaimPolicyReduction>,
): LeadQueueEntry[] {
  const entries: LeadQueueEntry[] = [];

  for (const candidate of candidates) {
    const entry = fromCandidate(candidate, claimIds?.get(candidate.id), claimPolicies?.get(candidate.id));
    if (entry) entries.push(entry);
  }

  entries.push(...buildSemanticDepthLeads(context.relationalGraph));

  for (const lead of context.guardAsymmetryLeads ?? []) {
    entries.push({
      id: `guard-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.sinkName}`).slice(0, 96)}`,
      source: 'guard-asymmetry',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.weak.file,
      function: lead.weak.name,
      hypothesis: `${lead.weak.name} reaches ${lead.sinkName} without sibling guard(s) ${lead.missingGuards.join(', ')}.`,
      evidence: lead.rationale,
      nextProbe: 'Read both weak and strong paths, prove whether the missing guard dominates the sensitive sink, then write a unit/fork test that calls the weak path from an unprivileged actor.',
      rootCause: 'weaker sibling path to the same sensitive sink',
      invariant: 'Only authorized or intended actors may mutate/reach the sensitive sink.',
      proofObligations: [
        { kind: 'guard-dominance', status: 'partially-supported', question: 'Prove the strong sibling guard is required and absent on the weak path.', evidence: lead.missingGuards.join(', ') },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review' as const, status: 'partially-supported' as const, question: 'Review pre-sink inline guards before treating this as missing authorization.', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'path-feasibility', status: 'unchecked', question: 'Show an unprivileged caller can reach the weak path and the sink in the same execution.' },
        { kind: 'actor-control', status: 'unchecked', question: 'Identify the caller, controlled inputs, and whether the weak path can affect another user or protocol state.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Show the sink changes value, authority, balances, or durable protocol state.' },
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.liabilityOmissionLeads ?? []) {
    entries.push({
      id: `liability-${slugify(`${lead.valuationFn.id}-${lead.assetSlot}-${lead.liabilitySlot}`).slice(0, 96)}`,
      source: 'liability-omission',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.valuationFn.file,
      function: lead.valuationFn.name,
      hypothesis: `${lead.valuationFn.name} may price assets without netting liability slot ${lead.liabilitySlot}.`,
      evidence: lead.rationale,
      nextProbe: 'Build an accounting probe that creates the liability, calls the valuation path, then asserts equity/NAV/share-price includes the liability before mint/redeem/withdraw.',
      rootCause: 'valuation omits claim-like liability state',
      invariant: 'Valuation must net all redeemable liabilities before pricing shares or withdrawals.',
      proofObligations: [
        { kind: 'value-movement', status: 'partially-supported', question: 'Prove the omitted slot is redeemable debt/claim and affects share/NAV economics.', evidence: lead.liabilitySlot },
        { kind: 'invariant-break', status: 'unchecked', question: 'Demonstrate a mint/redeem/withdraw sequence that extracts or misprices value.' },
        { kind: 'state-setup', status: 'unchecked', question: 'Create the minimum state where asset and liability slots diverge.' },
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.valueMovementGuardLeads ?? []) {
    entries.push({
      id: `value-move-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.movementSink}`).slice(0, 96)}`,
      source: 'value-movement-guard',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.weak.file,
      function: lead.weak.name,
      hypothesis: `${lead.weak.name} may perform ${lead.movementKind} value movement through ${lead.movementSink} without sibling guard(s) ${lead.missingGuards.join(', ')}.`,
      evidence: lead.rationale,
      nextProbe: 'Read the weak and strong movement paths, prove whether the weak path can move third-party/protocol value, then write the shortest unit/fork probe that calls the weak path as an unprivileged actor.',
      rootCause: 'weaker guarded path to value movement',
      invariant: 'Asset, collateral, fee, debt, share, and settlement movement must be restricted to intended actors and protocol phases.',
      proofObligations: [
        { kind: 'value-movement', status: 'partially-supported', question: 'Show the weak path reaches a concrete value movement sink.', evidence: lead.movementSink },
        { kind: 'actor-control', status: lead.controlEvidence?.length ? 'partially-supported' : 'unchecked', question: 'Identify caller control over sender, recipient, quantity, asset, or state used by the movement path.', evidence: lead.controlEvidence?.map((item) => item.reason).join(' | ') },
        { kind: 'guard-dominance', status: 'partially-supported', question: 'Prove sibling guard(s) are absent or weaker on the weak path.', evidence: lead.missingGuards.join(', ') },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review' as const, status: 'partially-supported' as const, question: 'Review pre-movement inline guards before treating this as missing authorization.', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'path-feasibility', status: 'unchecked', question: 'Show an unprivileged actor can reach the weak movement path with useful inputs.' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.stateMachineTransitionLeads ?? []) {
    entries.push({
      id: `state-machine-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.contract}-${lead.variable}`).slice(0, 96)}`,
      source: 'state-machine-transition',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.weak.file,
      function: lead.weak.name,
      hypothesis: `${lead.weak.name} may mutate ${lead.contract}.${lead.variable} through a forbidden, skipped, or weakly guarded state transition.`,
      evidence: lead.rationale,
      nextProbe: 'Map allowed state transitions, call the weak transition from an unprivileged actor, and assert whether settlement/redeem/value paths become reachable out of order.',
      rootCause: 'weak state-machine transition',
      invariant: 'Protocol phases and terminal states must only transition through intended guarded orderings.',
      proofObligations: [
        { kind: 'state-transition', status: 'partially-supported', question: 'Identify allowed and forbidden from/to states for this slot.', evidence: `${lead.contract}.${lead.variable}` },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review' as const, status: 'partially-supported' as const, question: 'Review pre-transition inline guards before treating this as phase bypass.', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'path-feasibility', status: 'unchecked', question: 'Show an unprivileged actor can reach the transition with useful inputs.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Tie the state transition to payout, redemption, withdrawal, authority, or durable protocol disruption.' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.signatureReplayLeads ?? []) {
    entries.push({
      id: `signature-${slugify(`${lead.function.file}-${lead.function.name}`).slice(0, 96)}`,
      source: 'signature-replay',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.function.file,
      function: lead.function.name,
      hypothesis: `${lead.function.name} may have replay/cancel/fill/domain divergence around signature and nonce/order state.`,
      evidence: lead.rationale,
      nextProbe: 'Build a replay matrix over sign/fill/cancel/execute paths, checking nonce consumption timing, domain separation, deadline enforcement, and ERC1271/proxy path parity.',
      rootCause: 'signature or nonce replay surface',
      invariant: 'A valid authorization must be single-use, action-scoped, domain-scoped, deadline-bounded, and equivalent across signer paths.',
      proofObligations: [
        { kind: 'digest-binding', status: (lead.missingEvidence ?? []).some((item) => /domain|chain|verifying/i.test(item)) ? 'unchecked' : 'partially-supported', question: 'Prove signed digest includes signer, action/typehash, domain, chain, verifying contract, nonce/order, and deadline.', evidence: lead.signatureSignals.join(', ') },
        { kind: 'single-use-state', status: (lead.missingEvidence ?? []).some((item) => /nonce|order|fill|cancel write/i.test(item)) ? 'unchecked' : 'partially-supported', question: 'Identify nonce/order/cancel/fill slots and prove consumption before or atomically with effects.', evidence: [...lead.nonceSlots, ...lead.orderSlots].join(', ') },
        { kind: 'path-parity', status: 'unchecked', question: 'Compare EOA, ERC1271, proxy, safe, permit, and delegated-signer validation paths.' },
        { kind: 'cross-path-reuse', status: 'unchecked', question: 'Prove a signature accepted by one public path cannot be reused in another.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Show replay reaches transfer, fill, claim, withdrawal, approval, or settlement impact.' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.oracleSettlementLeads ?? []) {
    entries.push({
      id: `oracle-settlement-${slugify(`${lead.function.file}-${lead.function.name}`).slice(0, 96)}`,
      source: 'oracle-settlement',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.function.file,
      function: lead.function.name,
      hypothesis: `${lead.function.name} may let oracle/resolution state directly affect settlement or payout.`,
      evidence: lead.rationale,
      nextProbe: 'Trace oracle source freshness/finality/dispute checks into settlement state, then assert whether a stale/manipulated/early value changes redeemable payout.',
      rootCause: 'oracle-dependent settlement path',
      invariant: 'Settlement and payout must only consume finalized, fresh, dispute-safe oracle/resolution data.',
      proofObligations: [
        { kind: 'oracle-source', status: 'partially-supported', question: 'Identify oracle source and its trust/freshness/finality assumptions.', evidence: lead.oracleSignals.join(', ') },
        { kind: 'freshness-finality', status: 'unchecked', question: 'Prove timestamp/round/finality/dispute-window checks dominate settlement.' },
        { kind: 'settlement-coupling', status: 'unchecked', question: 'Show the oracle read finalizes or changes settlement state.' },
        { kind: 'manipulation-window', status: 'unchecked', question: 'Show stale/spot/early/disputed value is feasible under attacker timing/control.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Show wrong oracle/resolution state changes payout, collateral, liquidation, redemption, or fee movement.', evidence: lead.settlementSignals.join(', ') },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.callbackValueCompositeLeads ?? []) {
    entries.push({
      id: `callback-value-${slugify(`${lead.function.file}-${lead.function.name}`).slice(0, 96)}`,
      source: 'callback-value-composite',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.function.file,
      function: lead.function.name,
      hypothesis: `${lead.function.name} has write → external/callback → read/write ordering tied to value signals.`,
      evidence: lead.rationale,
      nextProbe: 'Build the shortest callback/reentry sequence and assert whether post-callback reads consume stale or attacker-influenced state for value movement.',
      rootCause: 'callback boundary before invariant restoration',
      invariant: 'External callbacks must not observe or influence partially-updated state used for later value/security decisions.',
      proofObligations: [
        { kind: 'callback-control', status: 'partially-supported', question: 'Prove the external call can invoke attacker-controlled code or a token/receiver hook.', evidence: lead.sequence.map((op) => `${op.kind}:${op.target}@${op.line}`).join(' -> ') },
        { kind: 'callback-boundary', status: 'partially-supported', question: 'Prove callback/reentry can reach a relevant entrypoint before invariant restoration.' },
        { kind: 'state-setup', status: 'unchecked', question: 'Identify pre-call state that can become stale or attacker-influenced across callback.' },
        { kind: 'post-call-consumption', status: 'partially-supported', question: 'Tie post-call state consumption to value/security movement.', evidence: lead.valueSignals.join(', ') },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const lead of context.approvalDrainLeads ?? []) {
    entries.push({
      id: `approval-${slugify(`${lead.contract}-${lead.function}`).slice(0, 96)}`,
      source: 'approval-drain',
      lifecycle: 'needs-proof',
      severityGuess: lead.score >= 0.75 ? 'high' : 'medium',
      confidence: clamp01(lead.score),
      file: lead.file,
      function: lead.function,
      hypothesis: `${lead.contract}.${lead.function} dispatches to an attacker-controlled target; standing approvals may be drainable if custody exists.`,
      evidence: lead.rationale,
      nextProbe: 'Prove whether the contract holds third-party ERC20 approvals, whether the target/selector is allowlisted, and whether transferFrom(victim, attacker) can be reached.',
      rootCause: 'attacker-controlled external call target',
      invariant: 'User approvals held by the protocol must not be spendable through attacker-selected call targets.',
      proofObligations: [
        { kind: 'actor-control', status: 'partially-supported', question: 'Show attacker controls the dispatched target or selector.', evidence: lead.slotId },
        { kind: 'value-movement', status: 'unchecked', question: 'Show the protocol contract custodies third-party approvals or token balances.' },
        { kind: 'guard-dominance', status: 'unchecked', question: 'Show there is no allowlist/selector validation on the dispatched target.' },
      ],
      sourceRef: lead as unknown as Record<string, unknown>,
    });
  }

  for (const hypothesis of context.slotGraphContext?.hypotheses ?? []) {
    entries.push({
      id: `slot-${slugify(hypothesis.hypothesisId).slice(0, 96)}`,
      source: 'slot-graph',
      lifecycle: 'needs-proof',
      severityGuess: hypothesis.score >= 8 ? 'high' : 'medium',
      confidence: clamp01(hypothesis.score / 12),
      file: hypothesis.pair.write.file,
      function: hypothesis.pair.write.function,
      hypothesis: hypothesis.summary,
      evidence: hypothesis.scoreBreakdown.map((item) => `${item.rule}: ${item.reason}`).join(' | '),
      nextProbe: 'Construct the shortest write→read sequence over this slot, then assert whether the later read consumes attacker-influenced or stale state for value/authority movement.',
      rootCause: 'suspicious storage write/read relation',
      invariant: 'Sensitive reads must not consume attacker-controlled, stale, or unauthorized state.',
      proofObligations: [
        { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove the write and read are reachable in a real transaction sequence.', evidence: hypothesis.pair.slotId },
        { kind: 'actor-control', status: hypothesis.pair.write.tainted ? 'partially-supported' : 'unchecked', question: 'Show attacker control over the written value or sequence timing.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Tie the read of the written slot to asset, authority, accounting, or settlement impact.' },
      ],
      sourceRef: hypothesis as unknown as Record<string, unknown>,
    });
  }

  for (const [index, chain] of (context.slotGraphContext?.crossTreeChains ?? context.slotGraphContext?.artifact.crossTreeChains ?? []).entries()) {
    const seed = chain.seedWrite;
    entries.push({
      id: `cross-tree-${slugify(`${chain.templateId}-${seed.contract}-${seed.function}-${index}`).slice(0, 96)}`,
      source: 'slot-graph',
      lifecycle: 'needs-proof',
      severityGuess: chain.score >= 8 ? 'high' : 'medium',
      confidence: clamp01(chain.score / 12),
      file: seed.file,
      function: seed.function,
      hypothesis: chain.summary,
      evidence: [
        `seed=${seed.file}:${seed.line}:${seed.contract}.${seed.function}:${seed.slotId}`,
        `sites=${chain.crossSites.slice(0, 4).map((site) => `${site.file}:${site.line}:${site.contract}.${site.function}:${site.slotId}`).join(' | ')}`,
      ].join(' | '),
      nextProbe: 'Build the shortest cross-contract transaction sequence through the computed edges, then assert whether the seeded write can influence cross-tree value, authority, or settlement reads.',
      rootCause: 'cross-tree storage/control seam requiring proof',
      invariant: 'Cross-contract state seams must not let one subsystem violate another subsystem’s value, authority, settlement, or accounting assumptions.',
      proofObligations: [
        { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove the dispatcher can reach every computed cross-tree edge in one realistic sequence.', evidence: chain.edges.map((edge) => `${edge.fromContract}.${edge.fromFunction}->${edge.toContract}.${edge.toFunction ?? '?'}`).join(' | ') },
        { kind: 'cross-path-reuse', status: 'partially-supported', question: 'Show whether the cross-tree read consumes state written under weaker assumptions in another component.' },
        { kind: 'value-movement', status: 'unchecked', question: 'Tie the cross-tree seam to concrete asset, authority, settlement, or accounting impact.' },
        ...(chain.reentrant ? [{ kind: 'callback-boundary' as const, status: 'partially-supported' as const, question: 'Prove whether the chain crosses a callback/reentry boundary before invariant restoration.' }] : []),
      ],
      sourceRef: chain as unknown as Record<string, unknown>,
    });
  }

  return dedupeLeadQueue(entries.map(withDiscoveryScore))
    .sort((a, b) => (b.discoveryScore ?? b.confidence) - (a.discoveryScore ?? a.confidence) || a.id.localeCompare(b.id));
}

function dedupeLeadQueue(entries: LeadQueueEntry[]): LeadQueueEntry[] {
  const best = new Map<string, LeadQueueEntry>();
  for (const entry of entries) {
    const key = [
      entry.source,
      entry.file,
      entry.function ?? '',
      slugify(entry.rootCause ?? entry.invariant ?? entry.hypothesis).slice(0, 80),
    ].join('::');
    const current = best.get(key);
    if (!current || entry.confidence > current.confidence) best.set(key, entry);
  }
  return [...best.values()];
}

function probeTypeForLead(entry: LeadQueueEntry): InvariantProbeType {
  if (entry.runtimeDependency || entry.proofObligations.some((o) => o.kind === 'runtime-context')) return 'fork';
  if (
    entry.source === 'liability-omission' ||
    entry.source === 'slot-graph' ||
    entry.source === 'value-movement-guard' ||
    entry.source === 'state-machine-transition' ||
    entry.source === 'oracle-settlement' ||
    entry.source === 'callback-value-composite'
  ) return 'invariant';
  if (entry.source === 'semantic-depth') {
    if (entry.proofObligations.some((o) => o.kind === 'cross-path-reuse' || o.kind === 'single-use-state')) return 'invariant';
    return entry.proofObligations.some((o) => o.kind === 'value-movement' && o.status === 'partially-supported') ? 'invariant' : 'unit';
  }
  if (entry.source === 'signature-replay') return 'unit';
  if (entry.source === 'approval-drain') return 'fork';
  return 'unit';
}

function breakSignalsForLead(entry: LeadQueueEntry): string[] {
  const signals = new Set<string>();
  for (const obligation of entry.proofObligations) {
    if (obligation.kind === 'actor-control') signals.add('authority-boundary');
    if (obligation.kind === 'guard-dominance') signals.add('authority-boundary');
    if (obligation.kind === 'value-movement') signals.add('accounting-drift');
    if (obligation.kind === 'runtime-context') signals.add('runtime-boundary');
    if (obligation.kind === 'state-setup') signals.add('state-transition');
    if (obligation.kind === 'state-transition') signals.add('state-transition');
    if (obligation.kind === 'signature-validity') signals.add('authorization-boundary');
    if (obligation.kind === 'digest-binding') signals.add('authorization-boundary');
    if (obligation.kind === 'single-use-state') signals.add('authorization-boundary');
    if (obligation.kind === 'path-parity') signals.add('authorization-boundary');
    if (obligation.kind === 'cross-path-reuse') signals.add('authorization-boundary');
    if (obligation.kind === 'oracle-source') signals.add('oracle-boundary');
    if (obligation.kind === 'freshness-finality') signals.add('oracle-boundary');
    if (obligation.kind === 'settlement-coupling') signals.add('state-transition');
    if (obligation.kind === 'manipulation-window') signals.add('oracle-boundary');
    if (obligation.kind === 'callback-boundary') signals.add('callback-boundary');
    if (obligation.kind === 'callback-control') signals.add('callback-boundary');
    if (obligation.kind === 'post-call-consumption') signals.add('accounting-drift');
    if (obligation.kind === 'inline-guard-review') signals.add('authority-boundary');
  }
  const text = [entry.hypothesis, entry.evidence, entry.rootCause, entry.invariant, entry.nextProbe].filter(Boolean).join(' ');
  if (
    /(zero|0|empty).{0,40}(denominator|divisor)|denominator.{0,40}(zero|0)|divide[- ]?by[- ]?zero|division by zero|panic\(0x12\)/i.test(text) &&
    /(previewwithdraw|previewredeem|maxwithdraw|maxredeem|preview|muldiv|view)/i.test(text)
  ) {
    signals.add('view-zero-denominator');
  }
  if (/call target|approval|transferFrom/i.test(entry.hypothesis + entry.evidence)) signals.add('arbitrary-call-target');
  return [...signals].slice(0, 8);
}

function isConcreteLowBoundaryLead(entry: LeadQueueEntry): boolean {
  const text = [entry.hypothesis, entry.evidence, entry.rootCause, entry.invariant, entry.nextProbe].filter(Boolean).join(' ');
  return entry.source === 'hunter-candidate' &&
    (entry.severityGuess === 'low' || entry.severityGuess === 'info') &&
    /(test|poc|fuzz|invariant|forge|foundry|hardhat|simulate|assert|reproduce|expectrevert)/i.test(entry.nextProbe) &&
    (
      /(zero|0|empty).{0,40}(denominator|divisor)|denominator.{0,40}(zero|0)|divide[- ]?by[- ]?zero|division by zero|panic\(0x12\)/i.test(text) ||
      /(round|precision|scale|decimal|muldiv|truncate|cast|uint\d+|int\d+)/i.test(text)
    );
}

function rankDiverseLeads(entries: LeadQueueEntry[], maxTargets: number): LeadQueueEntry[] {
  const maxPerSource = envPositiveInt('ARGUS_MAX_LEAD_TARGETS_PER_SOURCE') ?? 3;
  const maxPerFile = envPositiveInt('ARGUS_MAX_LEAD_TARGETS_PER_FILE') ?? 2;
  const bySource = new Map<string, number>();
  const byFile = new Map<string, number>();
  const byFunction = new Set<string>();
  const selected: LeadQueueEntry[] = [];
  const ranked = [...entries].sort((a, b) =>
    (b.discoveryScore ?? b.confidence) - (a.discoveryScore ?? a.confidence) ||
    b.confidence - a.confidence ||
    a.id.localeCompare(b.id),
  );

  for (const entry of ranked) {
    if (selected.length >= maxTargets) break;
    const fnKey = `${entry.file}:${entry.function ?? ''}:${entry.rootCause ?? entry.source}`;
    const sourceCount = bySource.get(entry.source) ?? 0;
    const fileCount = byFile.get(entry.file) ?? 0;
    if (sourceCount >= maxPerSource) continue;
    if (fileCount >= maxPerFile) continue;
    if (byFunction.has(fnKey)) continue;
    selected.push(entry);
    bySource.set(entry.source, sourceCount + 1);
    byFile.set(entry.file, fileCount + 1);
    byFunction.add(fnKey);
  }

  if (selected.length < maxTargets) {
    for (const entry of ranked) {
      if (selected.includes(entry)) continue;
      selected.push(entry);
      if (selected.length >= maxTargets) break;
    }
  }

  return selected;
}

export function leadQueueToInvariantTargets(entries: LeadQueueEntry[], maxTargets = 12): InvariantTarget[] {
  const effectiveMax = envPositiveInt('ARGUS_MAX_LEAD_PROBE_TARGETS') ?? maxTargets;
  return rankDiverseLeads(entries
    .filter((entry) => entry.lifecycle !== 'annotated-known-risk')
    .filter((entry) => (entry.discoveryScore ?? entry.confidence) >= 0.5 || isConcreteLowBoundaryLead(entry)), effectiveMax)
    .map((entry, index) => {
      const property = [
        entry.invariant ?? entry.hypothesis,
        `Proof obligations: ${entry.proofObligations.map((o) => `${o.kind}=${o.status}`).join(', ')}`,
        `Next probe: ${entry.nextProbe}`,
      ].join(' ');
      return {
        id: `lead-${slugify(entry.id).slice(0, 40)}-${index + 1}`,
        source: 'lead',
        property,
        type: entry.source,
        critical: entry.severityGuess === 'critical' || entry.severityGuess === 'high',
        components: [entry.file, entry.function ?? ''].filter(Boolean).slice(0, 8),
        assets: entry.impactAsset ? [entry.impactAsset] : [],
        accountingVariables: [],
        entrypoints: entry.function ? [`${entry.file}:${entry.function}`] : [entry.file],
        expectedProbeType: probeTypeForLead(entry),
        breakSignals: breakSignalsForLead(entry),
        leadId: entry.id,
        // Roadmap §Phase 4 (release-blocker fix): thread the canonical claim
        // id onto lead-derived targets so probes/evidence join back to
        // canonical_claims.
        claimId: entry.claimId,
        discoveryScore: entry.discoveryScore,
        scoreBreakdown: entry.scoreBreakdown,
        proofObligations: entry.proofObligations.map((obligation) => ({
          kind: obligation.kind,
          status: obligation.status,
          question: obligation.question,
          evidence: obligation.evidence,
        })),
        probeExecutableHint: entry.nextProbe,
      };
    });
}
