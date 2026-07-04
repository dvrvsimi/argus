/**
 * Guard-asymmetry detector — a STRUCTURAL, name-free, self-validating lead finder.
 *
 * Insight (converged from the 2026 EVM post-mortems in docs/postmortems/, see
 * docs/deterministic-pattern-integration.md): when the SAME sink — a callee function or a
 * storage slot — is reached by two or more callers/writers whose guard-sets differ, the
 * WEAKER path is the lead. The stronger sibling is the *evidence the guard was intended*, so
 * this has very low false-positive rate and needs NO function-name regex — only graph shape.
 *
 * It captures, on the existing relational graph alone:
 *   - CrossCurve: expressExecute() reaches the dispatch sink with fewer guards than execute()
 *   - USPD / Aurellion: an unprivileged writer of the owner/admin slot beside a privileged one
 *   - NegRiskModule double-resolution shape: a writer of result[] missing the guard a sibling has
 *   - Perps / settlement: a withdrawal sink reachable by a path that skips a sibling's check
 *
 * This is the OPPOSITE of brittle pattern matching: it does not know what any function does;
 * it only observes that the codebase guards a sink on one path and not on another.
 */

import type { FileContent, GuardAsymmetryLead, RelationalGraph, RelationalNode } from '../types/index.js';
import { buildSourceMap, findDominatingInlineGuards, matchedAllMissingGuards } from './path-guards.js';

export type { GuardAsymmetryLead };

const ATTACKER_REACHABLE = new Set(['external', 'public', 'unknown', undefined as unknown as string]);

function norm(s: string): string {
  return s.trim().toLowerCase().replace(/\s+/g, ' ').replace(/\(.*$/, '');
}

function isReadOnly(node: RelationalNode | undefined): boolean {
  const mut = (node?.mutability ?? '').toLowerCase();
  return mut.includes('view') || mut.includes('pure');
}

/**
 * The set of guards a node carries: modifiers ∪ roles ONLY.
 *
 * Deliberately NOT including `require(...)` conditions: the relational graph's `requires[]` is a
 * flat, path-INSENSITIVE per-function list, so a require can sit after an early-return and not
 * actually dominate a given sink — attributing it as an edge-guard produces false positives
 * (empirically the dominant FP on real code). Modifiers/roles ARE function-level and uniformly
 * dominate every sink in the body, so they are sound edge-guards. Trade-off: require-based and
 * call-based guard asymmetries (e.g. an inline `gateway.validateContractCall()` call) are NOT
 * captured yet — that needs path-sensitive / guard-call extraction. Missing them yields false
 * NEGATIVES (safe), never floods.
 */
export function guardSet(node: RelationalNode | undefined): Set<string> {
  const g = new Set<string>();
  if (!node) return g;
  const mods = new Set<string>();
  for (const m of node.modifiers ?? []) {
    const n = norm(m);
    if (n) { mods.add(n); g.add(`mod:${n}`); }
  }
  for (const r of node.roles ?? []) {
    const n = norm(r);
    // Don't double-count a role that is just the modifier name echoed back
    // (the role extractor emits e.g. "onlyRoles" as a pseudo-role).
    if (n && !mods.has(n)) g.add(`role:${n}`);
  }
  return g;
}

/** Group caller node-ids by the sink they reach, preserving the earliest sink line. */
function callersBySink(graph: RelationalGraph, kind: 'calls' | 'writes'): Map<string, Map<string, number | undefined>> {
  const bySink = new Map<string, Map<string, number | undefined>>();
  for (const e of graph.edges) {
    if (e.kind !== kind) continue;
    let callers = bySink.get(e.to);
    if (!callers) {
      callers = new Map<string, number | undefined>();
      bySink.set(e.to, callers);
    }
    const previous = callers.get(e.from);
    callers.set(e.from, previous === undefined ? e.line : (e.line === undefined ? previous : Math.min(previous, e.line)));
  }
  return bySink;
}

function nodeName(graph: RelationalGraph, id: string): string {
  return graph.nodes.get(id)?.name ?? id.split('::').pop() ?? id;
}

function analyzeSink(
  graph: RelationalGraph,
  sinkId: string,
  callerLines: Map<string, number | undefined>,
  sinkKind: 'callee' | 'slot',
  out: GuardAsymmetryLead[],
  sourceByPath: Map<string, string>,
): void {
  if (callerLines.size < 2) return;
  // The sink must be SENSITIVE. Slot-writes are state mutation (inherently sensitive). For a
  // callee sink, require it to resolve to a state-mutating function — skip view/pure helpers
  // (hashOrder, computePositionId) and parser artifacts ("assembly", library "add").
  if (sinkKind === 'callee') {
    const sn = graph.nodes.get(sinkId);
    if (!sn || sn.kind !== 'function' || isReadOnly(sn)) return;
  }
  const callers = [...callerLines.keys()].map((id) => ({ id, node: graph.nodes.get(id), guards: guardSet(graph.nodes.get(id)), sinkLine: callerLines.get(id) }));
  const strongs = callers.filter((c) => c.guards.size > 0);
  if (strongs.length === 0) return; // no sibling guards the sink → no evidence it needs one

  for (const weak of callers) {
    const node = weak.node;
    const visibility = node?.visibility ?? 'unknown';
    // Only flag attacker-reachable weak paths; an internal/private weak caller is reached only
    // through (possibly guarded) public callers, so it is not itself the entry.
    if (!ATTACKER_REACHABLE.has(visibility)) continue;
    // A view/pure weak caller cannot be the entry for a state-mutating exploit.
    if (isReadOnly(node)) continue;

    // Best strong sibling = the one exposing the most guards the weak path lacks,
    // BUT only when the weak path's guards are a STRICT SUBSET of the sibling's. If the
    // weak path carries a guard the sibling does NOT have (disjoint/incomparable sets),
    // the two paths are guarded *differently* (e.g. onlyOwner vs onlyAdmin) — that is not
    // an under-guarded path and must not be flagged. Empirically this was the dominant FP.
    let best: { strong: typeof strongs[number]; missing: string[] } | undefined;
    for (const s of strongs) {
      if (s.id === weak.id) continue;
      const missing = [...s.guards].filter((g) => !weak.guards.has(g)); // strong has, weak lacks
      if (missing.length === 0) continue;
      const extra = [...weak.guards].filter((g) => !s.guards.has(g));   // weak has, strong lacks
      if (extra.length > 0) continue; // not a subset → differently-guarded, not under-guarded
      if (!best || missing.length > best.missing.length) best = { strong: s, missing };
    }
    if (!best) continue;

    const inlineGuards = findDominatingInlineGuards(
      sourceByPath.get(node?.file ?? ''),
      node,
      { sinkLine: weak.sinkLine, missingGuards: best.missing },
    );
    const inlineDominatesMissing = matchedAllMissingGuards(inlineGuards, best.missing);
    if (inlineDominatesMissing) continue;

    const stateWrite = sinkKind === 'slot';
    const externalEntry = visibility === 'external' || visibility === 'public';
    const fullyUnguarded = weak.guards.size === 0; // strongest signal: a totally open path
    let score = 0.4;
    score += Math.min(0.3, best.missing.length * 0.15);
    if (fullyUnguarded) score += 0.15;
    if (stateWrite) score += 0.2;
    if (externalEntry) score += 0.1;
    if (inlineGuards.length > 0) score -= inlineGuards.some((guard) => guard.matchedMissingGuards?.length) ? 0.15 : 0.05;
    score = Math.min(1, score);

    const sinkName = nodeName(graph, sinkId);
    out.push({
      sinkKind,
      sinkId,
      sinkName,
      weak: {
        id: weak.id,
        name: node?.name ?? weak.id,
        file: node?.file ?? '',
        visibility,
        guards: [...weak.guards],
      },
      strong: { id: best.strong.id, name: best.strong.node?.name ?? best.strong.id, guards: [...best.strong.guards] },
      missingGuards: best.missing,
      inlineGuards: inlineGuards.length > 0 ? inlineGuards : undefined,
      score,
      rationale:
        `${sinkKind === 'slot' ? 'Storage slot' : 'Callee'} "${sinkName}" is ${sinkKind === 'slot' ? 'written' : 'reached'} by ` +
        `both ${node?.name ?? weak.id} (${visibility}) and ${best.strong.node?.name ?? best.strong.id}, but the latter enforces ` +
        `guard(s) [${best.missing.join(', ')}] that ${node?.name ?? weak.id} does not. A sibling guarding the same sink is ` +
        `evidence the guard is required; verify whether the unguarded path is an intended exception or a missing check.`,
    });
  }
}

/**
 * Find guard-asymmetry leads across the whole relational graph. Pure; deterministic
 * (sinks/leads emitted in graph edge order). `minScore` filters weak leads.
 */
export function findGuardAsymmetries(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number; includeCalleeSinks?: boolean; files?: FileContent[] } = {},
): GuardAsymmetryLead[] {
  const minScore = opts.minScore ?? 0.5;
  const maxLeads = opts.maxLeads ?? 50;
  // Slot-write asymmetry is the sound, default core (an authority/state slot written by a
  // guarded setter AND an unguarded initializer — the USPD/Aurellion class). Callee-sink mode
  // is OPT-IN: `calls` edges carry raw target names (not resolvable node ids), so the
  // callee-sensitivity filter can't run on real extraction, and the call-based guards it would
  // need (e.g. an inline gateway.validateContractCall()) are not extracted yet. Enable only
  // when callee nodes resolve.
  const includeCallee = opts.includeCalleeSinks ?? false;
  const leads: GuardAsymmetryLead[] = [];
  const sourceByPath = buildSourceMap(opts.files ?? []);

  for (const [sinkId, callers] of callersBySink(graph, 'writes')) {
    analyzeSink(graph, sinkId, callers, 'slot', leads, sourceByPath);
  }
  if (includeCallee) {
    for (const [sinkId, callers] of callersBySink(graph, 'calls')) {
      analyzeSink(graph, sinkId, callers, 'callee', leads, sourceByPath);
    }
  }

  return leads
    .filter((l) => l.score >= minScore)
    .sort((a, b) => b.score - a.score || a.sinkId.localeCompare(b.sinkId))
    .slice(0, maxLeads);
}
