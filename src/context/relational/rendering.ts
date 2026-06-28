/**
 * Layer 4 — Aider-style relational injection.
 *
 * Takes ranked graph nodes and produces a compact Aider-style ASCII block
 * wrapped in a `<relational_context>` XML tag, sized to fit a 4096-token
 * budget (binary-searched).
 */

import type {
  RelationalContext,
  RelationalGraph,
  RelationalNode,
} from '../../types/index.js';
import { type MemorySeedsMap, type RankableHunter, rankGraph } from '../relational-rank.js';

export interface InjectOptions {
  hunter: RankableHunter;
  tokenBudget?: number;
  minNodes?: number;
  memorySeeds?: MemorySeedsMap;
}

const DEFAULT_TOKEN_BUDGET = 4096;
const MIN_NODES_FLOOR = 8;

export function buildRelationalContext(
  graph: RelationalGraph,
  options: InjectOptions,
): RelationalContext {
  const ranked = rankGraph(graph, {
    hunter: options.hunter,
    memorySeeds: options.memorySeeds,
  });
  const fnNodes = ranked.map((record) => record.node).filter((node) => node.kind === 'function');
  const scoreById = new Map(ranked.map((record) => [record.node.id, record.score]));

  if (fnNodes.length === 0) {
    return {
      injectionText: '',
      tokenEstimate: 0,
      includedNodes: [],
      rankPersonalization: options.hunter,
    };
  }

  const rawBudget = options.tokenBudget ?? DEFAULT_TOKEN_BUDGET;
  const budget = Math.floor(rawBudget * 0.9);
  const minNodes = Math.max(MIN_NODES_FLOOR, options.minNodes ?? 0);

  let lo = Math.min(minNodes, fnNodes.length);
  let hi = fnNodes.length;
  let bestText = '';
  let bestCount = 0;
  let bestTokens = 0;
  let bestIncluded: string[] = [];

  const renderAt = (count: number, opts?: RenderOptions): { text: string; tokens: number; included: string[] } => {
    const picked = fnNodes.slice(0, count);
    const pinned = computeReachPins(graph, new Set(picked.map((node) => node.id)), scoreById);
    const allFns = [...picked];
    for (const id of pinned) {
      const node = graph.nodes.get(id);
      if (node && node.kind === 'function') allFns.push(node);
    }
    const text = renderInjection(allFns, graph, opts, pinned, scoreById);
    return { text, tokens: estimateTokens(text), included: allFns.map((node) => node.id) };
  };

  const fitCompactWithinBudget = (maxNodes: number): { text: string; tokens: number; included: string[] } => {
    let compactBest = renderAt(1, { compact: true });
    if (maxNodes <= 1) return compactBest;
    let compactLo = 1;
    let compactHi = maxNodes;
    while (compactLo <= compactHi) {
      const mid = Math.floor((compactLo + compactHi) / 2);
      const rendered = renderAt(mid, { compact: true });
      if (rendered.tokens <= budget) {
        compactBest = rendered;
        compactLo = mid + 1;
      } else {
        compactHi = mid - 1;
      }
    }
    return compactBest;
  };

  const lower = renderAt(lo);
  if (lower.tokens > budget) {
    const shrunk = fitCompactWithinBudget(lo);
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

  let searchLo = lo + 1;
  while (searchLo <= hi) {
    const mid = Math.floor((searchLo + hi) / 2);
    const rendered = renderAt(mid);
    if (rendered.tokens <= budget) {
      bestText = rendered.text;
      bestCount = mid;
      bestTokens = rendered.tokens;
      bestIncluded = rendered.included;
      searchLo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  void bestCount;

  return {
    injectionText: bestText,
    tokenEstimate: bestTokens,
    includedNodes: bestIncluded,
    rankPersonalization: options.hunter,
  };
}

function computeReachPins(
  graph: RelationalGraph,
  picked: Set<string>,
  scoreById: Map<string, number>,
  capPerSource = 5,
  capTotal = 50,
): Set<string> {
  const pinned = new Set<string>();
  if (graph.edges.length === 0) return pinned;
  const reachBySource = new Map<string, string[]>();
  for (const edge of graph.edges) {
    if (edge.kind !== 'reaches') continue;
    if (!picked.has(edge.from) || picked.has(edge.to)) continue;
    const list = reachBySource.get(edge.from) ?? [];
    list.push(edge.to);
    reachBySource.set(edge.from, list);
  }
  const sortedSources = [...reachBySource.keys()].sort();
  for (const source of sortedSources) {
    const ranked = (reachBySource.get(source) ?? [])
      .filter((id) => !pinned.has(id))
      .map((id) => ({ id, score: scoreById.get(id) ?? 0 }))
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
    for (const record of ranked.slice(0, capPerSource)) {
      pinned.add(record.id);
      if (pinned.size >= capTotal) return pinned;
    }
  }
  return pinned;
}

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
  const byFile = new Map<string, Map<string, RelationalNode[]>>();
  for (const node of nodes) {
    const fileMap = byFile.get(node.file) ?? new Map<string, RelationalNode[]>();
    const contract = node.contract ?? '(free)';
    const list = fileMap.get(contract) ?? [];
    list.push(node);
    fileMap.set(contract, list);
    byFile.set(node.file, fileMap);
  }

  const contractIndex = new Map<string, RelationalNode>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'contract') {
      contractIndex.set(`${node.file}::${node.contract ?? node.name}`, node);
    }
  }

  const includedIds = new Set(nodes.map((node) => node.id));

  const lines: string[] = [];
  lines.push('<relational_context>');
  lines.push(
    '<!-- Aider-style cross-contract map. ⋮ indicates elided code. Each function lists its',
    '     storage reads/writes, external calls, and modifier chain so you can reason about',
    '     multi-contract interactions without re-reading every source file. -->',
  );
  let extractorLabel = String(graph.extractor);
  if (graph.fileExtractors) {
    const counts: Record<string, number> = {};
    for (const extractor of Object.values(graph.fileExtractors)) {
      counts[extractor] = (counts[extractor] ?? 0) + 1;
    }
    const totalTagged = Object.values(counts).reduce((sum, count) => sum + count, 0);
    const breakdown = Object.entries(counts)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, count]) => `${name}=${count}`)
      .join(', ');
    extractorLabel = `${graph.extractor} (${breakdown}; ${totalTagged} files)`;
  }
  lines.push(`<!-- extractor=${extractorLabel} nodes=${graph.nodes.size} edges=${graph.edges.length} -->`);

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

  const reachLines = renderReachEdges(graph, includedIds, opts, scoreById);
  if (reachLines.length > 0) {
    lines.push('<reaches>');
    lines.push(...reachLines);
    lines.push('</reaches>');
  }

  for (const file of [...byFile.keys()].sort()) {
    lines.push(`${file}:`);
    lines.push('⋮...');
    const fileMap = byFile.get(file)!;
    for (const contract of [...fileMap.keys()].sort()) {
      const fnNodes = fileMap.get(contract)!;
      const contractNode = contractIndex.get(`${file}::${contract}`);
      const inherits = contractNode?.inherits?.length
        ? ` is ${contractNode.inherits.join(', ')}`
        : '';
      lines.push(`│contract ${contract}${inherits} {`);
      const sortedFns = fnNodes.slice().sort((left, right) => (left.line ?? 0) - (right.line ?? 0));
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
  const reachEdges = graph.edges.filter((edge) => edge.kind === 'reaches');
  if (reachEdges.length === 0) return [];

  const contractByNodeId = new Map<string, string>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'function' && node.contract) contractByNodeId.set(node.id, node.contract);
  }

  const grouped = new Map<string, Set<string>>();
  for (const edge of reachEdges) {
    if (!includedIds.has(edge.from) || !includedIds.has(edge.to)) continue;
    const fromContract = contractByNodeId.get(edge.from);
    const toContract = contractByNodeId.get(edge.to);
    if (!fromContract || !toContract || fromContract === toContract) continue;
    const set = grouped.get(edge.from) ?? new Set<string>();
    set.add(edge.to);
    grouped.set(edge.from, set);
  }

  const cap = opts.compact ? 5 : 12;
  const lines: string[] = [];
  const sortedSources = [...grouped.keys()].sort(
    (left, right) => (scoreById.get(right) ?? 0) - (scoreById.get(left) ?? 0) || left.localeCompare(right),
  );
  for (const source of sortedSources) {
    const allDests = [...grouped.get(source)!].sort(
      (left, right) => (scoreById.get(right) ?? 0) - (scoreById.get(left) ?? 0) || left.localeCompare(right),
    );
    const dests = allDests.slice(0, cap);
    const more = allDests.length > cap ? `, … (${allDests.length - cap} more)` : '';
    lines.push(`  ${shortFnLabel(source)} ⟶ [${dests.map(shortFnLabel).join(', ')}${more}]`);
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
  lines.push(`│    function ${fn.signature ?? `${fn.name}()`}${vis}${mut}${modChain}${pinMark}`);

  const reads = (fn.reads ?? []).slice(0, opts.compact ? 4 : 12);
  if (reads.length > 0) lines.push(`│        // reads: ${reads.join(', ')}`);
  const writes = (fn.writes ?? []).slice(0, opts.compact ? 4 : 12);
  if (writes.length > 0) lines.push(`│        // writes: ${writes.join(', ')}`);
  const calls = (fn.calls ?? []).slice(0, opts.compact ? 4 : 12);
  if (calls.length > 0) lines.push(`│        // calls: ${calls.join(', ')}`);
  if (fn.hasLowLevelCall) lines.push('│        // (uses low-level call/delegatecall/staticcall)');
}

function renderRoleMap(graph: RelationalGraph, opts: RenderOptions): string[] {
  if (!graph.roleMap || graph.roleMap.length === 0) return [];
  const byRole = new Map<string, Array<{ fn: string; holders: string[] }>>();
  for (const edge of graph.roleMap) {
    const list = byRole.get(edge.role) ?? [];
    list.push({ fn: edge.functionId, holders: edge.staticHolders });
    byRole.set(edge.role, list);
  }
  const lines: string[] = [];
  for (const role of [...byRole.keys()].sort()) {
    const entries = byRole.get(role)!;
    const holders = [...new Set(entries.flatMap((entry) => entry.holders))].slice(0, 6);
    const count = entries.length;
    const sample = entries
      .slice(0, opts.compact ? 2 : 5)
      .map((entry) => shortFnLabel(entry.fn))
      .join(', ');
    lines.push(`  ${role} → ${count} gated fn(s): [${sample}${count > 5 && !opts.compact ? ', …' : ''}]${holders.length > 0 ? `; static holders: [${holders.join(', ')}]` : ''}`);
  }
  return lines;
}

function renderStateMachines(graph: RelationalGraph): string[] {
  if (!graph.stateMachines || graph.stateMachines.length === 0) return [];
  const lines: string[] = [];
  for (const record of graph.stateMachines) {
    const fns = record.transitionFunctions.slice(0, 6).map(shortFnLabel).join(', ');
    lines.push(`  ${record.contract}.${record.variable} ← transitioned by [${fns}${record.transitionFunctions.length > 6 ? ', …' : ''}]`);
  }
  return lines;
}

function shortFnLabel(id: string): string {
  const parts = id.split('::');
  if (parts.length >= 3) return `${parts[1]}.${parts.slice(2).join('::')}`;
  if (parts.length === 2) {
    const basename = parts[0].split('/').pop() ?? parts[0];
    return `${basename}.${parts[1]}`;
  }
  return id;
}

export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}
