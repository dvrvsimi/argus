import type {
  CallbackValueCompositeLead,
  ControlSummary,
  FileContent,
  OracleSettlementLead,
  RelationalGraph,
  RelationalNode,
  SignatureReplayLead,
  StateMachineTransitionLead,
} from '../types/index.js';
import { guardSet } from './guard-asymmetry.js';
import { buildSourceMap, findDominatingInlineGuards, matchedAllMissingGuards } from './path-guards.js';

export type {
  CallbackValueCompositeLead,
  OracleSettlementLead,
  SignatureReplayLead,
  StateMachineTransitionLead,
};

const ATTACKER_REACHABLE = new Set(['external', 'public', 'unknown', undefined as unknown as string]);

const STATE_VAR_RE =
  /(state|status|phase|stage|mode|resolved|finalized|settled|paused|locked|closed|initialized|active|flag|dispute|challenge|claimed)/i;
const SIGNATURE_RE =
  /(signature|signer|ecrecover|isvalidsignature|permit|eip712|domainseparator|digest|typeddata|witness|authorization)/i;
const NONCE_ORDER_RE =
  /(nonce|salt|deadline|expiry|expiration|cancel|filled|executed|used|order|permit|approval|allowance|claim|request)/i;
const ORACLE_RE =
  /(oracle|twap|slot0|answer|round|feed|pyth|chainlink|uma|dvm|aggregator|latestAnswer|latestRoundData|getPrice|priceFeed)/i;
const SETTLEMENT_RE =
  /(settle|resolve|report|redeem|payout|liquidat|finali[sz]e|dispute|answer|condition|outcome|result)/i;
const VALUE_RE =
  /(transfer|transferfrom|safetransfer|mint|burn|withdraw|redeem|claim|deposit|wrap|unwrap|refund|fee|payout|collateral|asset|share|balance|reserve|debt)/i;

function isReadOnly(node: RelationalNode): boolean {
  const mut = (node.mutability ?? '').toLowerCase();
  return mut.includes('view') || mut.includes('pure');
}

function attackerReachable(node: RelationalNode): boolean {
  return ATTACKER_REACHABLE.has(node.visibility ?? 'unknown');
}

function textOf(node: RelationalNode): string {
  return [
    node.id,
    node.name,
    node.signature ?? '',
    ...(node.calls ?? []),
    ...(node.reads ?? []),
    ...(node.writes ?? []),
    ...(node.requires ?? []),
    ...(node.temporalOrdering ?? []).map((op) => op.target),
  ].join(' ');
}

function missingSubset(weak: Set<string>, strong: Set<string>): string[] | null {
  const missing = [...strong].filter((guard) => !weak.has(guard));
  if (missing.length === 0) return null;
  const extra = [...weak].filter((guard) => !strong.has(guard));
  if (extra.length > 0) return null;
  return missing;
}

function nodesById(graph: RelationalGraph): Map<string, RelationalNode> {
  return graph.nodes;
}

function functionNodes(graph: RelationalGraph): RelationalNode[] {
  return [...graph.nodes.values()].filter((node) => node.kind === 'function');
}

function firstWriteLine(graph: RelationalGraph, nodeId: string, variable: string): number | undefined {
  const lines = graph.edges
    .filter((edge) => edge.kind === 'writes' && edge.from === nodeId && edge.to === variable && typeof edge.line === 'number')
    .map((edge) => edge.line as number)
    .sort((a, b) => a - b);
  return lines[0];
}

function signalList(values: string[], pattern: RegExp, cap = 8): string[] {
  return [...new Set(values.filter((value) => pattern.test(value)))].slice(0, cap);
}

function controlEvidence(node: RelationalNode, subjectKind: string): ControlSummary[] | undefined {
  const out = (node.controlFacts ?? [])
    .filter((fact) => fact.subjectKind === subjectKind)
    .map((fact) => ({ actor: fact.actor, strength: fact.strength, reason: `${fact.subject}: ${fact.reason}` }))
    .slice(0, 5);
  return out.length > 0 ? out : undefined;
}

function hasRequire(node: RelationalNode, pattern: RegExp): boolean {
  return (node.requires ?? []).some((req) => pattern.test(req));
}

export function findStateMachineTransitionLeads(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number; files?: FileContent[] } = {},
): StateMachineTransitionLead[] {
  const minScore = opts.minScore ?? 0.55;
  const maxLeads = opts.maxLeads ?? 50;
  const byId = nodesById(graph);
  const sourceByPath = buildSourceMap(opts.files ?? []);
  const leads: StateMachineTransitionLead[] = [];
  const seen = new Set<string>();

  for (const machine of graph.stateMachines ?? []) {
    if (!STATE_VAR_RE.test(machine.variable)) continue;
    const transitions = machine.transitionFunctions
      .map((id) => byId.get(id))
      .filter((node): node is RelationalNode => {
        if (!node || node.kind !== 'function') return false;
        return !isReadOnly(node);
      });
    if (transitions.length < 2) continue;
    const strongs = transitions
      .map((node) => ({ node, guards: guardSet(node) }))
      .filter((record) => record.guards.size > 0);

    for (const weak of transitions) {
      if (!attackerReachable(weak)) continue;
      const weakGuards = guardSet(weak);
      let best: { node: RelationalNode; missing: string[] } | undefined;
      for (const strong of strongs) {
        if (strong.node.id === weak.id) continue;
        const missing = missingSubset(weakGuards, strong.guards);
        if (!missing) continue;
        if (!best || missing.length > best.missing.length) best = { node: strong.node, missing };
      }
      if (!best && weakGuards.size > 0) continue;
      const missingGuards = best?.missing ?? [];
      const inlineGuards = findDominatingInlineGuards(
        sourceByPath.get(weak.file),
        weak,
        { sinkLine: firstWriteLine(graph, weak.id, machine.variable), missingGuards },
      );
      if (best && matchedAllMissingGuards(inlineGuards, missingGuards)) continue;
      let score = 0.45;
      if (weakGuards.size === 0) score += 0.15;
      if (best) score += Math.min(0.25, best.missing.length * 0.12);
      if (SETTLEMENT_RE.test(textOf(weak))) score += 0.1;
      if (VALUE_RE.test(textOf(weak))) score += 0.1;
      if (inlineGuards.length > 0) score -= inlineGuards.some((guard) => guard.matchedMissingGuards?.length) ? 0.15 : 0.05;
      score = Math.min(1, score);
      if (score < minScore) continue;
      const key = `${machine.contract}::${machine.variable}::${weak.id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      leads.push({
        variable: machine.variable,
        contract: machine.contract,
        weak: {
          id: weak.id,
          name: weak.name,
          file: weak.file,
          visibility: weak.visibility ?? 'unknown',
          guards: [...weakGuards],
        },
        strong: best
          ? { id: best.node.id, name: best.node.name, guards: [...guardSet(best.node)] }
          : undefined,
        missingGuards,
        inlineGuards: inlineGuards.length > 0 ? inlineGuards : undefined,
        controlEvidence: controlEvidence(weak, 'storage-write'),
        missingEvidence: [
          !best ? 'no stronger sibling guard extracted for comparison' : '',
          !inlineGuards.length ? 'no pre-transition inline guard extracted before first write' : '',
        ].filter(Boolean),
        safeEvidence: inlineGuards.length > 0 ? ['pre-transition inline guard evidence observed; review semantic equivalence'] : undefined,
        intendedDesignChecks: [
          'Confirm allowed enum/status transitions and terminal states from protocol docs/tests.',
          'Confirm public transitions are self-only or monotonic before treating as bypass.',
        ],
        score,
        rationale:
          `State variable ${machine.contract}.${machine.variable} is transitioned by attacker-reachable ${weak.name}` +
          `${best ? ` with weaker guards than sibling ${best.node.name} ([${best.missing.join(', ')}])` : ' with no extracted function-level guard while multiple functions mutate it'}. ` +
          `Verify phase ordering, terminal-state mutation, skipped-state, and settlement/redeem sequencing around this transition.`,
      });
    }
  }

  return leads.sort((a, b) => b.score - a.score || a.weak.id.localeCompare(b.weak.id)).slice(0, maxLeads);
}

export function findSignatureReplayLeads(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number } = {},
): SignatureReplayLead[] {
  const minScore = opts.minScore ?? 0.55;
  const maxLeads = opts.maxLeads ?? 40;
  const leads: SignatureReplayLead[] = [];

  for (const node of functionNodes(graph)) {
    if (isReadOnly(node) || !attackerReachable(node)) continue;
    const text = textOf(node);
    if (!SIGNATURE_RE.test(text)) continue;
    const slots = [...(node.reads ?? []), ...(node.writes ?? [])];
    const nonceSlots = signalList(slots, /nonce|salt|used|executed|filled|cancel/i);
    const orderSlots = signalList(slots, /order|permit|approval|allowance|claim|request|authorization/i);
    const signatureSignals = signalList([node.name, node.signature ?? '', ...(node.calls ?? []), ...(node.requires ?? [])], SIGNATURE_RE);
    if (nonceSlots.length === 0 && orderSlots.length === 0 && !NONCE_ORDER_RE.test(text)) continue;
    const writesNonce = (node.writes ?? []).some((slot) => /nonce|salt|used|executed|filled|cancel/i.test(slot));
    const readsNonce = (node.reads ?? []).some((slot) => /nonce|salt|used|executed|filled|cancel/i.test(slot));
    const hasDeadlineGuard = hasRequire(node, /deadline|expiry|expiration|block\.timestamp/i);
    const hasDomainGuard = /domain|chainid|verifyingcontract|typeddata|_hashTypedData/i.test(text);
    let score = 0.45;
    if (signatureSignals.length > 0) score += 0.15;
    if (readsNonce && !writesNonce) score += 0.2;
    if (writesNonce) score += 0.1;
    if (VALUE_RE.test(text)) score += 0.1;
    if (!hasDeadlineGuard) score += 0.04;
    if (!hasDomainGuard) score += 0.04;
    if (!hasRequire(node, /nonce/i) && !writesNonce) score += 0.04;
    score = Math.min(1, score);
    if (score < minScore) continue;
    leads.push({
      function: { id: node.id, name: node.name, file: node.file, visibility: node.visibility ?? 'unknown' },
      nonceSlots,
      orderSlots,
      signatureSignals,
      controlEvidence: controlEvidence(node, 'signature-field'),
      missingEvidence: [
        !writesNonce ? 'no nonce/order/fill/cancel write extracted in same function' : '',
        !hasDeadlineGuard ? 'no extracted deadline/expiry require' : '',
        !hasDomainGuard ? 'no extracted domain/chain/verifying-contract binding signal' : '',
      ].filter(Boolean),
      safeEvidence: [
        writesNonce ? 'nonce/order state write extracted' : '',
        hasDeadlineGuard ? 'deadline/expiry guard extracted' : '',
        hasDomainGuard ? 'domain/chain/verifying-contract binding signal extracted' : '',
      ].filter(Boolean),
      intendedDesignChecks: [
        'Compare EOA, ERC1271, proxy, safe, permit, and preapproved paths for digest/state parity.',
        'Treat missing local nonce write as safe only if a shared internal verifier consumes it atomically.',
      ],
      score,
      rationale:
        `${node.name} has signature/authorization signals (${signatureSignals.join(', ') || 'signature-shaped code'}) ` +
        `and nonce/order state signals (${[...nonceSlots, ...orderSlots].join(', ') || 'name/require-level signals'}). ` +
        `Verify nonce consumption ordering, replay after cancel/fill, domain separation, deadline checks, and ERC1271/proxy signature path parity.`,
    });
  }

  return leads.sort((a, b) => b.score - a.score || a.function.id.localeCompare(b.function.id)).slice(0, maxLeads);
}

export function findOracleSettlementLeads(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number } = {},
): OracleSettlementLead[] {
  const minScore = opts.minScore ?? 0.55;
  const maxLeads = opts.maxLeads ?? 40;
  const leads: OracleSettlementLead[] = [];

  for (const node of functionNodes(graph)) {
    if (isReadOnly(node) || !attackerReachable(node)) continue;
    const text = textOf(node);
    if (!ORACLE_RE.test(text) || !SETTLEMENT_RE.test(text)) continue;
    const oracleSignals = signalList([node.name, node.signature ?? '', ...(node.calls ?? []), ...(node.reads ?? []), ...(node.requires ?? [])], ORACLE_RE);
    const settlementSignals = signalList([node.name, node.signature ?? '', ...(node.calls ?? []), ...(node.writes ?? []), ...(node.requires ?? [])], SETTLEMENT_RE);
    const writesSettlement = (node.writes ?? []).some((slot) => SETTLEMENT_RE.test(slot));
    const hasFreshness = hasRequire(node, /updatedAt|timestamp|round|stale|fresh|deadline|liveness|dispute|final/i);
    let score = 0.45;
    if (oracleSignals.length > 0) score += 0.15;
    if (settlementSignals.length > 0) score += 0.15;
    if (writesSettlement) score += 0.15;
    if (!hasFreshness) score += 0.08;
    score = Math.min(1, score);
    if (score < minScore) continue;
    leads.push({
      function: { id: node.id, name: node.name, file: node.file, visibility: node.visibility ?? 'unknown' },
      oracleSignals,
      settlementSignals,
      controlEvidence: controlEvidence(node, 'oracle-input'),
      missingEvidence: [
        !hasFreshness ? 'no extracted freshness/finality/dispute guard' : '',
        !writesSettlement ? 'no settlement-like storage write extracted in same function' : '',
      ].filter(Boolean),
      safeEvidence: [
        hasFreshness ? 'freshness/finality/dispute-shaped guard extracted' : '',
        writesSettlement ? 'settlement-like storage write extracted' : '',
      ].filter(Boolean),
      intendedDesignChecks: [
        'Identify whether the oracle source is trusted, dispute-finalized, delayed, or locally supplied.',
        'Tie wrong value to payout/redemption/liquidation/settlement before escalating.',
      ],
      score,
      rationale:
        `${node.name} combines oracle/resolution signals (${oracleSignals.join(', ') || 'oracle-shaped code'}) with ` +
        `settlement/payout signals (${settlementSignals.join(', ') || 'settlement-shaped code'}). Verify stale/manipulable oracle reads, ` +
        `missing dispute/timing guards, and whether incorrect resolution can move redeemable value.`,
    });
  }

  return leads.sort((a, b) => b.score - a.score || a.function.id.localeCompare(b.function.id)).slice(0, maxLeads);
}

export function findCallbackValueCompositeLeads(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number } = {},
): CallbackValueCompositeLead[] {
  const minScore = opts.minScore ?? 0.55;
  const maxLeads = opts.maxLeads ?? 40;
  const leads: CallbackValueCompositeLead[] = [];

  for (const node of functionNodes(graph)) {
    if (isReadOnly(node) || !attackerReachable(node)) continue;
    const ops = node.temporalOrdering ?? [];
    if (ops.length < 3) continue;
    const externalCallIndex = ops.findIndex((op) => op.kind === 'call' && /(\.|call|delegatecall|staticcall|transfer|safeTransfer|on[A-Z]|callback|receive|hook)/.test(op.target));
    if (externalCallIndex <= 0 || externalCallIndex >= ops.length - 1) continue;
    const before = ops.slice(0, externalCallIndex);
    const after = ops.slice(externalCallIndex + 1);
    const hasWriteBefore = before.some((op) => op.kind === 'write');
    const hasReadOrWriteAfter = after.some((op) => op.kind === 'read' || op.kind === 'write');
    const valueSignals = signalList(ops.map((op) => op.target), VALUE_RE);
    if (!hasWriteBefore || !hasReadOrWriteAfter || valueSignals.length === 0) continue;
    let score = 0.5;
    if (node.hasLowLevelCall) score += 0.1;
    if ((node.writes?.length ?? 0) > 0 && (node.reads?.length ?? 0) > 0) score += 0.1;
    if (guardSet(node).size === 0) score += 0.08;
    if (valueSignals.some((signal) => /transfer|withdraw|redeem|claim|mint|burn/i.test(signal))) score += 0.12;
    score = Math.min(1, score);
    if (score < minScore) continue;
    const window = ops.slice(Math.max(0, externalCallIndex - 3), Math.min(ops.length, externalCallIndex + 4));
    leads.push({
      function: { id: node.id, name: node.name, file: node.file, visibility: node.visibility ?? 'unknown' },
      sequence: window,
      valueSignals,
      controlEvidence: controlEvidence(node, 'call-target'),
      missingEvidence: [
        !node.hasLowLevelCall ? 'external target/control not proven low-level; callback feasibility must be checked' : '',
        guardSet(node).size === 0 ? 'no extracted reentrancy/phase guard' : '',
      ].filter(Boolean),
      safeEvidence: [
        guardSet(node).size > 0 ? `function-level guards extracted: ${[...guardSet(node)].join(', ')}` : '',
      ].filter(Boolean),
      intendedDesignChecks: [
        'Distinguish trusted/static calls from attacker-controlled callbacks.',
        'Prove post-call state is consumed for value/security, not only events/bookkeeping.',
      ],
      score,
      rationale:
        `${node.name} writes state, crosses an external/callback boundary (${ops[externalCallIndex].target}), then reads/writes state again around value signals ` +
        `[${valueSignals.join(', ')}]. Verify reentrancy/read-only-reentrancy/stale-state sequencing and whether the post-callback state controls value movement.`,
    });
  }

  return leads.sort((a, b) => b.score - a.score || a.function.id.localeCompare(b.function.id)).slice(0, maxLeads);
}
