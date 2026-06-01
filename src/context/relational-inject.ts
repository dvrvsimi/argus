/**
 * Layer 4 — Aider-style relational injection.
 *
 * Takes ranked graph nodes and produces a compact Aider-style ASCII block
 * wrapped in a `<relational_context>` XML tag, sized to fit a 4096-token
 * budget (binary-searched).
 *
 * Token estimation: we don't depend on a real tokenizer. We use the
 * chars/4 heuristic, well-aligned with typical LLM tokenizers within ±15%.
 * If the consumer later wants tiktoken accuracy, swap `estimateTokens`.
 *
 * Output format (per design):
 *
 *   contracts/path/File.sol:
 *   ⋮...
 *   │contract Foo {
 *   │    function bar(uint256) external onlyRole(ADMIN_ROLE) {
 *   │        // reads: balances, totalSupply
 *   │        // writes: balances
 *   │        // calls: Token.safeTransfer (external)
 *   │        // modifiers: onlyRole(ADMIN_ROLE), nonReentrant
 *   ⋮...
 */

import type {
  RelationalContext,
  RelationalGraph,
  RelationalNode,
} from '../types/index.js';
import { type MemorySeedsMap, type RankableHunter, rankGraph } from './relational-rank.js';

export interface InjectOptions {
  hunter: RankableHunter;
  /** Target token budget for the injection (defaults to 4096). */
  tokenBudget?: number;
  /** Lower bound on nodes to always include (truncate signatures only). */
  minNodes?: number;
  /**
   * Memory-driven personalization (confirmed boost / notABug suppress).
   * Forwarded to {@link rankGraph}. Omitted = no memory adjustment.
   */
  memorySeeds?: MemorySeedsMap;
}

const DEFAULT_TOKEN_BUDGET = 4096;
const MIN_NODES_FLOOR = 8;

/** Convenience: rank + format in one call. */
export function buildRelationalContext(
  graph: RelationalGraph,
  options: InjectOptions,
): RelationalContext {
  const ranked = rankGraph(graph, {
    hunter: options.hunter,
    memorySeeds: options.memorySeeds,
  });
  // Only function-kind nodes are useful for injection content — contracts /
  // variables / modifiers / events are referenced via the per-function lines.
  const fnNodes = ranked.map((r) => r.node).filter((n) => n.kind === 'function');
  const scoreById = new Map(ranked.map((r) => [r.node.id, r.score]));

  if (fnNodes.length === 0) {
    return {
      injectionText: '',
      tokenEstimate: 0,
      includedNodes: [],
      rankPersonalization: options.hunter,
    };
  }

  // Safety margin: chars/4 heuristic underestimates real tokenizers on
  // multi-byte glyphs (│ ⋮ ⟶ →). Without a 10% margin, callers passing
  // tokenBudget=4096 can silently overflow by ~600 tokens at the LLM.
  const rawBudget = options.tokenBudget ?? DEFAULT_TOKEN_BUDGET;
  const budget = Math.floor(rawBudget * 0.9);
  const minNodes = Math.max(MIN_NODES_FLOOR, options.minNodes ?? 0);

  // Binary-search the largest N picked-by-rank for which formatted output
  // (picked + reach-pinned destinations) fits the budget.
  let lo = Math.min(minNodes, fnNodes.length);
  let hi = fnNodes.length;
  let bestText = '';
  let bestCount = 0;
  let bestTokens = 0;
  let bestIncluded: string[] = [];

  const renderAt = (n: number, opts?: RenderOptions): { text: string; tokens: number; included: string[] } => {
    const picked = fnNodes.slice(0, n);
    const pinned = computeReachPins(graph, new Set(picked.map((p) => p.id)), scoreById);
    const allFns = [...picked];
    for (const id of pinned) {
      const node = graph.nodes.get(id);
      if (node && node.kind === 'function') allFns.push(node);
    }
    const text = renderInjection(allFns, graph, opts, pinned, scoreById);
    return { text, tokens: estimateTokens(text), included: allFns.map((n) => n.id) };
  };

  // Always render at least the floor (truncating fields if needed). The
  // returned `lower` is reused as the binary-search seed below — we avoid
  // re-rendering at `lo` inside the loop (C9).
  const lower = renderAt(lo);
  if (lower.tokens > budget && lo > MIN_NODES_FLOOR) {
    // Even the floor doesn't fit — shrink fields and retry.
    const shrunk = renderAt(Math.max(MIN_NODES_FLOOR, 1), { compact: true });
    return {
      injectionText: shrunk.text,
      tokenEstimate: shrunk.tokens,
      includedNodes: shrunk.included,
      rankPersonalization: options.hunter,
    };
  }
  bestText = lower.text;
  bestCount = lo;
  bestTokens = lower.tokens;
  bestIncluded = lower.included;

  // Binary search above the cached `lo` seed — start the next probe at lo+1
  // to avoid re-rendering `lo` (already computed as `lower`).
  let searchLo = lo + 1;
  while (searchLo <= hi) {
    const mid = Math.floor((searchLo + hi) / 2);
    const r = renderAt(mid);
    if (r.tokens <= budget) {
      bestText = r.text;
      bestCount = mid;
      bestTokens = r.tokens;
      bestIncluded = r.included;
      searchLo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  void bestCount; // count is captured implicitly via bestIncluded.length

  return {
    injectionText: bestText,
    tokenEstimate: bestTokens,
    includedNodes: bestIncluded,
    rankPersonalization: options.hunter,
  };
}

/**
 * Pin destinations of reach edges whose source is in the picked set.
 *
 * The chain-hunter prompt requires every step in a chain finding to cite a
 * graph edge that appears in the injection. Without pinning, the highest-
 * leverage reach edge — a high-ranked entry function that reaches a low-
 * ranked internal sink (the exact F1 shape: presentPOI → _resizeAllocation)
 * — gets silently elided when the sink doesn't make the top-N rank cut.
 *
 * Strategy: for each picked source, pin up to `capPerSource` destinations
 * ordered by destination PageRank score (highest first). Cap total pins at
 * `capTotal` to bound token-budget impact.
 */
function computeReachPins(
  graph: RelationalGraph,
  picked: Set<string>,
  scoreById: Map<string, number>,
  capPerSource = 5,
  capTotal = 50,
): Set<string> {
  const pinned = new Set<string>();
  if (graph.edges.length === 0) return pinned;
  // Group reach edges by source for efficient per-source ranking.
  const reachBySource = new Map<string, string[]>();
  for (const e of graph.edges) {
    if (e.kind !== 'reaches') continue;
    if (!picked.has(e.from)) continue;
    if (picked.has(e.to)) continue;
    const arr = reachBySource.get(e.from) ?? [];
    arr.push(e.to);
    reachBySource.set(e.from, arr);
  }
  // Sort picked sources deterministically for stable pin selection.
  const sortedSources = [...reachBySource.keys()].sort();
  for (const src of sortedSources) {
    const dests = reachBySource.get(src)!;
    const ranked = dests
      .filter((d) => !pinned.has(d))
      .map((d) => ({ id: d, score: scoreById.get(d) ?? 0 }))
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
    for (const r of ranked.slice(0, capPerSource)) {
      pinned.add(r.id);
      if (pinned.size >= capTotal) return pinned;
    }
  }
  return pinned;
}

// ─── Format ──────────────────────────────────────────────────────────────────

interface RenderOptions {
  compact?: boolean;
}

function renderInjection(
  nodes: RelationalNode[],
  graph: RelationalGraph,
  opts: RenderOptions = {},
  pinnedIds: Set<string> = new Set(),
  scoreById: Map<string, number> = new Map(),
): string {
  // Group nodes by file → contract.
  const byFile = new Map<string, Map<string, RelationalNode[]>>();
  for (const n of nodes) {
    const fileMap = byFile.get(n.file) ?? new Map<string, RelationalNode[]>();
    const contract = n.contract ?? '(free)';
    const arr = fileMap.get(contract) ?? [];
    arr.push(n);
    fileMap.set(contract, arr);
    byFile.set(n.file, fileMap);
  }

  // Index contract nodes once — prior code did `[...graph.nodes.values()].find(...)`
  // inside the render loop, which is quadratic in node count × file count.
  const contractIndex = new Map<string, RelationalNode>();
  for (const n of graph.nodes.values()) {
    if (n.kind === 'contract') {
      contractIndex.set(`${n.file}::${n.contract ?? n.name}`, n);
    }
  }

  // Index the included nodes for reach-edge filtering.
  const includedIds = new Set(nodes.map((n) => n.id));

  const lines: string[] = [];
  lines.push('<relational_context>');
  lines.push(
    '<!-- Aider-style cross-contract map. ⋮ indicates elided code. Each function lists its',
    '     storage reads/writes, external calls, and modifier chain so you can reason about',
    '     multi-contract interactions without re-reading every source file. -->',
  );
  // C7: enrich the extractor comment with per-extractor file counts when
  // available, so the reader can tell whether Slither actually enriched
  // anything vs the fallback regex doing all the work.
  let extractorLabel = String(graph.extractor);
  if (graph.fileExtractors) {
    const counts: Record<string, number> = {};
    for (const ext of Object.values(graph.fileExtractors)) {
      counts[ext] = (counts[ext] ?? 0) + 1;
    }
    const totalTagged = Object.values(counts).reduce((s, n) => s + n, 0);
    const breakdown = Object.entries(counts)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    extractorLabel = `${graph.extractor} (${breakdown}; ${totalTagged} files)`;
  }
  lines.push(`<!-- extractor=${extractorLabel} nodes=${graph.nodes.size} edges=${graph.edges.length} -->`);

  // Append a compact role-map section if any roles were resolved.
  const roleLines = renderRoleMap(graph, opts);
  if (roleLines.length > 0) {
    lines.push('<role_gates>');
    lines.push(...roleLines);
    lines.push('</role_gates>');
  }

  const stateLines = renderStateMachines(graph);
  if (stateLines.length > 0) {
    lines.push('<state_machines>');
    lines.push(...stateLines);
    lines.push('</state_machines>');
  }

  // Render reachability edges that connect TWO included function nodes.
  // Only include edges that span contracts (the high-signal ones) — same-contract
  // reach within the function listing is already implied by the call edges.
  const reachLines = renderReachEdges(graph, includedIds, opts, scoreById);
  if (reachLines.length > 0) {
    lines.push('<reaches>');
    lines.push(...reachLines);
    lines.push('</reaches>');
  }

  // Sorted file paths for deterministic output.
  const sortedFiles = [...byFile.keys()].sort();
  for (const file of sortedFiles) {
    lines.push(`${file}:`);
    lines.push('⋮...');
    const fileMap = byFile.get(file)!;
    const sortedContracts = [...fileMap.keys()].sort();
    for (const contract of sortedContracts) {
      const fnNodes = fileMap.get(contract)!;
      const contractNode = contractIndex.get(`${file}::${contract}`);
      const inherits = contractNode?.inherits?.length
        ? ` is ${contractNode.inherits.join(', ')}`
        : '';
      lines.push(`│contract ${contract}${inherits} {`);
      const sortedFns = fnNodes.slice().sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
      for (const fn of sortedFns) {
        renderFunction(fn, lines, opts, pinnedIds.has(fn.id));
      }
      lines.push('│}');
    }
    lines.push('⋮...');
  }
  lines.push('</relational_context>');
  return lines.join('\n');
}

function renderReachEdges(
  graph: RelationalGraph,
  includedIds: Set<string>,
  opts: RenderOptions,
  scoreById: Map<string, number> = new Map(),
): string[] {
  const reachEdges = graph.edges.filter((e) => e.kind === 'reaches');
  if (reachEdges.length === 0) return [];

  const contractByNodeId = new Map<string, string>();
  for (const n of graph.nodes.values()) {
    if (n.kind === 'function' && n.contract) contractByNodeId.set(n.id, n.contract);
  }

  const grouped = new Map<string, Set<string>>();
  for (const e of reachEdges) {
    if (!includedIds.has(e.from) || !includedIds.has(e.to)) continue;
    const fromContract = contractByNodeId.get(e.from);
    const toContract = contractByNodeId.get(e.to);
    // Only render cross-contract reach (same-contract is implied by call edges).
    if (!fromContract || !toContract || fromContract === toContract) continue;
    const set = grouped.get(e.from) ?? new Set<string>();
    set.add(e.to);
    grouped.set(e.from, set);
  }

  const cap = opts.compact ? 5 : 12;
  const lines: string[] = [];
  // Sort sources by their PageRank score (descending) so the highest-leverage
  // reach roots surface first. Ties broken by id ascending for determinism.
  const sortedSources = [...grouped.keys()].sort(
    (a, b) => (scoreById.get(b) ?? 0) - (scoreById.get(a) ?? 0) || a.localeCompare(b),
  );
  for (const src of sortedSources) {
    // Sort destinations by PageRank score (descending), ties by id ascending —
    // so a capped list keeps the most-relevant reach targets (C5).
    const allDests = [...grouped.get(src)!].sort(
      (a, b) => (scoreById.get(b) ?? 0) - (scoreById.get(a) ?? 0) || a.localeCompare(b),
    );
    const dests = allDests.slice(0, cap);
    const more = allDests.length > cap ? `, … (${allDests.length - cap} more)` : '';
    lines.push(`  ${shortFnLabel(src)} ⟶ [${dests.map(shortFnLabel).join(', ')}${more}]`);
  }
  return lines;
}

function renderFunction(
  fn: RelationalNode,
  lines: string[],
  opts: RenderOptions,
  isPinned = false,
): void {
  const vis = fn.visibility && fn.visibility !== 'unknown' ? ` ${fn.visibility}` : '';
  const mut = fn.mutability ? ` ${fn.mutability}` : '';
  const modifiers = (fn.modifiers ?? []).slice(0, opts.compact ? 2 : 8);
  const modChain = modifiers.length > 0 ? ` ${modifiers.join(' ')}` : '';
  const pinMark = isPinned ? ' /* pinned by reach edge */' : '';
  const sigLine = `│    function ${fn.signature ?? `${fn.name}()`}${vis}${mut}${modChain}${pinMark}`;
  lines.push(sigLine);

  const reads = (fn.reads ?? []).slice(0, opts.compact ? 4 : 12);
  if (reads.length > 0) {
    lines.push(`│        // reads: ${reads.join(', ')}`);
  }
  const writes = (fn.writes ?? []).slice(0, opts.compact ? 4 : 12);
  if (writes.length > 0) {
    lines.push(`│        // writes: ${writes.join(', ')}`);
  }
  const calls = (fn.calls ?? []).slice(0, opts.compact ? 4 : 12);
  if (calls.length > 0) {
    lines.push(`│        // calls: ${calls.join(', ')}`);
  }
  if (fn.hasLowLevelCall) {
    lines.push(`│        // (uses low-level call/delegatecall/staticcall)`);
  }
}

function renderRoleMap(graph: RelationalGraph, opts: RenderOptions): string[] {
  if (!graph.roleMap || graph.roleMap.length === 0) return [];
  const byRole = new Map<string, Array<{ fn: string; holders: string[] }>>();
  for (const edge of graph.roleMap) {
    const arr = byRole.get(edge.role) ?? [];
    arr.push({ fn: edge.functionId, holders: edge.staticHolders });
    byRole.set(edge.role, arr);
  }
  const lines: string[] = [];
  const sortedRoles = [...byRole.keys()].sort();
  for (const role of sortedRoles) {
    const entries = byRole.get(role)!;
    const holders = [...new Set(entries.flatMap((e) => e.holders))].slice(0, 6);
    const fnsCount = entries.length;
    const sample = entries.slice(0, opts.compact ? 2 : 5).map((e) => shortFnLabel(e.fn)).join(', ');
    lines.push(`  ${role} → ${fnsCount} gated fn(s): [${sample}${fnsCount > 5 && !opts.compact ? ', …' : ''}]${holders.length > 0 ? `; static holders: [${holders.join(', ')}]` : ''}`);
  }
  return lines;
}

function renderStateMachines(graph: RelationalGraph): string[] {
  if (!graph.stateMachines || graph.stateMachines.length === 0) return [];
  const lines: string[] = [];
  for (const sm of graph.stateMachines) {
    const fns = sm.transitionFunctions.slice(0, 6).map(shortFnLabel).join(', ');
    lines.push(`  ${sm.contract}.${sm.variable} ← transitioned by [${fns}${sm.transitionFunctions.length > 6 ? ', …' : ''}]`);
  }
  return lines;
}

function shortFnLabel(id: string): string {
  // id shapes:
  //   `<file>::<contract>::<signature>`  — contract-scoped (most common)
  //   `<file>::<signature>`              — free function (no contract)
  //   <other>                            — synthetic edge targets (role::X, state::X::Y)
  const parts = id.split('::');
  if (parts.length >= 3) return `${parts[1]}.${parts.slice(2).join('::')}`;
  if (parts.length === 2) {
    // Free function: render as <filename>.<sig> using just the basename so
    // the label stays short.
    const basename = parts[0].split('/').pop() ?? parts[0];
    return `${basename}.${parts[1]}`;
  }
  return id;
}

// ─── Token estimation ────────────────────────────────────────────────────────

/**
 * Cheap chars/4 heuristic — within ~15% of tiktoken for English+code in
 * practice. We deliberately avoid the tiktoken native dep to keep the
 * install footprint small (per the "don't bloat the dependency tree"
 * constraint). Replaceable: swap this function with a tiktoken call without
 * changing any caller.
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}
