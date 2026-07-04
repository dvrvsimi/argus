import type {
  ControlSummary,
  FileContent,
  RelationalGraph,
  RelationalNode,
  ValueMovementArgumentEvidence,
  ValueMovementGuardLead,
  ValueMovementSite,
} from '../types/index.js';
import { guardSet } from './guard-asymmetry.js';
import { buildSourceMap, findDominatingInlineGuards, matchedAllMissingGuards } from './path-guards.js';

export type { ValueMovementGuardLead };

const ATTACKER_REACHABLE = new Set(['external', 'public', 'unknown', undefined as unknown as string]);

const STANDARD_PUBLIC_TOKEN_SURFACE = new Set([
  'approve',
  'transfer',
  'transferFrom',
  'safeTransferFrom',
  'balanceOf',
  'allowance',
]);

interface MovementSite {
  node: RelationalNode;
  target: string;
  line?: number;
  kind: ValueMovementGuardLead['movementKind'];
  guardSet: Set<string>;
  semantic: ValueMovementSite;
}

function isReadOnly(node: RelationalNode): boolean {
  const mut = (node.mutability ?? '').toLowerCase();
  return mut.includes('view') || mut.includes('pure');
}

function attackerReachable(node: RelationalNode): boolean {
  return ATTACKER_REACHABLE.has(node.visibility ?? 'unknown');
}

function methodName(target: string): string {
  const cleaned = target.replace(/\([^)]*\)$/g, '');
  const parts = cleaned.split('.');
  return parts[parts.length - 1] ?? cleaned;
}

function receiverName(target: string): string {
  const idx = target.lastIndexOf('.');
  return idx > 0 ? target.slice(0, idx) : '';
}

function movementKind(target: string): ValueMovementGuardLead['movementKind'] | null {
  const method = methodName(target).toLowerCase();
  if (method === 'safetransferfrom' || method === 'transferfrom') return 'transferFrom';
  if (method === 'safetransfer' || method === 'transfer') return 'transfer';
  if (method.includes('mint')) return 'mint';
  if (method.includes('burn')) return 'burn';
  if (method.includes('unwrap')) return 'unwrap';
  if (method.includes('wrap')) return 'wrap';
  if (method.includes('deposit')) return 'deposit';
  if (method.includes('withdraw')) return 'withdraw';
  if (method.includes('redeem')) return 'redeem';
  if (method.includes('fee') || method.includes('refund')) return 'fee';
  if (method === 'call' || method === 'send') return 'native-send';
  return null;
}

function movementKey(site: MovementSite): string {
  const receiver = (site.semantic.receiver ?? receiverName(site.target)).toLowerCase();
  const receiverPart = receiver && !/^(this|super)$/.test(receiver)
    ? receiver
    : `internal:${site.semantic.method.toLowerCase()}`;
  return `${site.kind}:${receiverPart}`;
}

function isLikelyStandardPublicTokenPath(node: RelationalNode, site: MovementSite): boolean {
  if (!STANDARD_PUBLIC_TOKEN_SURFACE.has(node.name)) return false;
  const targetMethod = methodName(site.target);
  return targetMethod.toLowerCase() === node.name.toLowerCase();
}

function controlForArg(node: RelationalNode, expression: string | undefined, line: number | undefined): ControlSummary | undefined {
  if (!expression) return undefined;
  const normalized = expression.replace(/\s+/g, ' ').trim();
  const facts = (node.controlFacts ?? []).filter((fact) =>
    fact.subjectKind === 'movement-arg' &&
    fact.subject.replace(/\s+/g, ' ').trim() === normalized &&
    (line === undefined || fact.line === undefined || fact.line === line),
  );
  return facts[0] ? { actor: facts[0].actor, strength: facts[0].strength, reason: facts[0].reason } : undefined;
}

function movementArg(node: RelationalNode, expression: string | undefined, role: ValueMovementArgumentEvidence['role'], line: number | undefined): ValueMovementArgumentEvidence | undefined {
  if (!expression) return undefined;
  return { expression, role, control: controlForArg(node, expression, line) };
}

function semanticSite(node: RelationalNode, target: string, line?: number, args: string[] = []): ValueMovementSite {
  const method = methodName(target);
  const kind = movementKind(target) ?? 'unknown';
  const receiver = receiverName(target) || undefined;
  const lower = method.toLowerCase();
  let sender: ValueMovementArgumentEvidence | undefined;
  let recipient: ValueMovementArgumentEvidence | undefined;
  let quantity: ValueMovementArgumentEvidence | undefined;

  if (lower === 'transferfrom' || lower === 'safetransferfrom') {
    sender = movementArg(node, args[0], 'sender', line);
    recipient = movementArg(node, args[1], 'receiver', line);
    quantity = movementArg(node, args[2], 'quantity', line);
  } else if (lower === 'transfer' || lower === 'safetransfer') {
    recipient = movementArg(node, args[0], 'receiver', line);
    quantity = movementArg(node, args[1], 'quantity', line);
  } else if (/mint|deposit|wrap|refund|fee|payout|claim/.test(lower)) {
    recipient = movementArg(node, args[0], 'receiver', line);
    quantity = movementArg(node, args[1] ?? args[0], 'quantity', line);
  } else if (/burn|withdraw|redeem|unwrap/.test(lower)) {
    sender = movementArg(node, args[0], 'sender', line);
    quantity = movementArg(node, args[1] ?? args[0], 'quantity', line);
  } else if (lower === 'call' || lower === 'send') {
    recipient = receiver ? movementArg(node, receiver, 'receiver', line) : undefined;
    quantity = movementArg(node, args[0], 'quantity', line);
  }

  return { sink: target, method, receiver, args, line, kind, sender, recipient, quantity };
}

function callTargets(node: RelationalNode): Array<{ target: string; line?: number; method?: string; receiver?: string; args?: string[] }> {
  const calls: Array<{ target: string; line?: number; method?: string; receiver?: string; args?: string[] }> = [];
  const temporalTargets = new Set<string>();
  for (const op of node.temporalOrdering ?? []) {
    if (op.kind !== 'call') continue;
    temporalTargets.add(op.target);
    calls.push({
      target: op.target,
      line: op.line,
      method: op.method,
      receiver: op.receiver,
      args: op.args,
    });
  }
  for (const call of node.calls ?? []) {
    if (!temporalTargets.has(call)) calls.push({ target: call });
  }
  return calls;
}

function movementSites(graph: RelationalGraph): MovementSite[] {
  const out: MovementSite[] = [];
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function') continue;
    if (isReadOnly(node)) continue;
    const guards = guardSet(node);
    for (const { target, line, args } of callTargets(node)) {
      const kind = movementKind(target);
      if (!kind) continue;
      out.push({ node, target, line, kind, guardSet: guards, semantic: semanticSite(node, target, line, args) });
    }
  }
  return out;
}

function missingSubset(weak: Set<string>, strong: Set<string>): string[] | null {
  const missing = [...strong].filter((guard) => !weak.has(guard));
  if (missing.length === 0) return null;
  const extra = [...weak].filter((guard) => !strong.has(guard));
  if (extra.length > 0) return null;
  return missing;
}

function scoreSite(weak: RelationalNode, site: MovementSite, missing: string[]): number {
  let score = 0.45;
  score += Math.min(0.25, missing.length * 0.12);
  if (site.guardSet.size === 0) score += 0.1;
  if (site.kind === 'transferFrom' || site.kind === 'mint' || site.kind === 'burn') score += 0.15;
  if (site.semantic.quantity?.expression) score += 0.05;
  if (site.semantic.recipient?.expression) score += 0.05;
  if (site.semantic.sender?.control?.actor === 'attacker' || site.semantic.recipient?.control?.actor === 'attacker') score += 0.08;
  if ((weak.writes?.length ?? 0) > 0) score += 0.1;
  if (weak.hasLowLevelCall) score += 0.05;
  return Math.min(1, score);
}

function controlEvidenceFor(site: MovementSite): ControlSummary[] | undefined {
  const evidence = [
    site.semantic.sender?.control,
    site.semantic.recipient?.control,
    site.semantic.quantity?.control,
  ].filter((item): item is ControlSummary => Boolean(item));
  return evidence.length > 0 ? evidence.slice(0, 4) : undefined;
}

export function findValueMovementGuardLeads(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number; files?: FileContent[] } = {},
): ValueMovementGuardLead[] {
  const minScore = opts.minScore ?? 0.55;
  const maxLeads = opts.maxLeads ?? 50;
  const sourceByPath = buildSourceMap(opts.files ?? []);
  const grouped = new Map<string, MovementSite[]>();

  for (const site of movementSites(graph)) {
    const list = grouped.get(movementKey(site)) ?? [];
    list.push(site);
    grouped.set(movementKey(site), list);
  }

  const leads: ValueMovementGuardLead[] = [];
  const seen = new Set<string>();
  for (const [key, sites] of grouped) {
    const strongs = sites.filter((site) => site.guardSet.size > 0);
    if (strongs.length === 0) continue;
    for (const weakSite of sites) {
      const weak = weakSite.node;
      if (!attackerReachable(weak)) continue;
      if (isLikelyStandardPublicTokenPath(weak, weakSite)) continue;

      let best: { site: MovementSite; missing: string[] } | undefined;
      for (const strongSite of strongs) {
        if (strongSite.node.id === weak.id) continue;
        const missing = missingSubset(weakSite.guardSet, strongSite.guardSet);
        if (!missing) continue;
        if (!best || missing.length > best.missing.length) best = { site: strongSite, missing };
      }
      if (!best) continue;
      const inlineGuards = findDominatingInlineGuards(
        sourceByPath.get(weak.file),
        weak,
        { sinkLine: weakSite.line, missingGuards: best.missing },
      );
      const inlineDominatesMissing = matchedAllMissingGuards(inlineGuards, best.missing);
      if (inlineDominatesMissing) continue;

      const score = scoreSite(weak, weakSite, best.missing);
      const adjustedScore = inlineGuards.length > 0
        ? Math.max(0, score - (inlineGuards.some((guard) => guard.matchedMissingGuards?.length) ? 0.15 : 0.05))
        : score;
      if (adjustedScore < minScore) continue;
      const dedupeKey = `${weak.id}::${key}::${best.site.node.id}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      leads.push({
        movementKind: weakSite.kind,
        movementSink: weakSite.target,
        movementSite: weakSite.semantic,
        controlEvidence: controlEvidenceFor(weakSite),
        weak: {
          id: weak.id,
          name: weak.name,
          file: weak.file,
          visibility: weak.visibility ?? 'unknown',
          guards: [...weakSite.guardSet],
        },
        strong: {
          id: best.site.node.id,
          name: best.site.node.name,
          guards: [...best.site.guardSet],
        },
        missingGuards: best.missing,
        inlineGuards: inlineGuards.length > 0 ? inlineGuards : undefined,
        missingEvidence: [
          !weakSite.semantic.quantity?.expression ? 'movement quantity argument not extracted' : '',
          !weakSite.semantic.recipient?.expression && weakSite.kind !== 'burn' ? 'movement receiver argument not extracted' : '',
        ].filter(Boolean),
        safeEvidence: [
          isLikelyStandardPublicTokenPath(weak, weakSite) ? 'standard public token surface' : '',
          inlineGuards.length > 0 ? 'pre-sink inline guards observed; must be semantically reviewed' : '',
        ].filter(Boolean),
        intendedDesignChecks: [
          'Confirm whether this is a standard self-directed public movement path.',
          'Confirm whether missing sibling guard is replaced by equivalent inline/upstream validation.',
        ],
        score: adjustedScore,
        rationale:
          `Value movement "${weakSite.target}" (${weakSite.kind}) appears in attacker-reachable ${weak.name} ` +
          `with weaker guards than sibling ${best.site.node.name}, which enforces [${best.missing.join(', ')}]. ` +
          `Verify whether ${weak.name} is an intended public movement path, or whether the missing guard enables ` +
          `unauthorized asset/collateral/fee movement.`,
      });
    }
  }

  return leads.sort((a, b) => b.score - a.score || a.weak.id.localeCompare(b.weak.id)).slice(0, maxLeads);
}
