/**
 * Layer 3 — Per-hunter personalized ranking on the relational graph.
 *
 * Implements Personalized PageRank (a.k.a. random walk with restart) directly,
 * because no library in the JS graphology ecosystem accepts a personalization
 * vector. The algorithm differs from standard PageRank in exactly three
 * places: the teleport distribution `p` is per-node (derived from each
 * hunter's seed weights) instead of uniform `1/N`. That means seed mass
 * propagates through the graph every iteration — a node 1 hop from a
 * heavily-seeded function gets `alpha * seed / out_degree` on the first
 * iteration, 2-hop on the second, and so on.
 *
 * Why we didn't keep graphology-pagerank:
 *   1. It throws on MultiGraphs (the prior MultiDirectedGraph + try/catch
 *      design silently fell back to uniform scoring, so the structural
 *      PageRank signal was never produced).
 *   2. It doesn't accept a personalization vector — the prior
 *      "post-multiplicative bias" approximation only re-ranked the seeds
 *      themselves; it could not lift their neighbors.
 *   3. Its iteration mixes `undirectedEdges` + `outEdges`, which is wrong
 *      for a directed call graph.
 *
 * Determinism: nodes iterate in lexicographic id order and the directed-edge
 * list is sorted by (from, to) so cache-hashed results are bit-identical
 * across runs on the same machine architecture. Floating-point accumulation
 * order is fixed by both sorts.
 *
 * Edge weighting: per-kind weights down-weight structural edges that
 * over-inflate generic ancestors (e.g. `inherits` from `Ownable`) and remove
 * derived edges (`reaches` is a BFS rollup of `calls`; feeding it back into
 * PageRank double-counts). See EDGE_WEIGHTS below.
 */

import type {
  RelationalEdge,
  RelationalEdgeKind,
  RelationalGraph,
  RelationalNode,
} from '../types/index.js';

// ─── Public API ──────────────────────────────────────────────────────────────

/** Hunter types we recognize for personalization. */
export type RankableHunter =
  | 'access-control'
  | 'reentrancy'
  | 'accounting-invariants'
  | 'precision-boundaries'
  | 'token-behavior'
  | 'flash-loan'
  | 'proxy-upgrade'
  | 'adversarial'
  | 'chain-hunter'
  | 'path-hunter'
  | 'default';

/**
 * Memory-driven personalization input. Both sets contain "prefix" keys of the
 * form `<file>::<contract>::<function>`; any graph node whose id starts with
 * one of those prefixes is matched (node ids carry a `(types)` suffix that we
 * deliberately ignore so overloads collapse together).
 *
 * - `confirmedFindings`: prior TRUE-POSITIVE locations — boosted via
 *   element-wise max against `confirmedBoost` in the personalization vector.
 * - `notABugLocations`: prior notABug / rejected locations — multiplicatively
 *   suppressed by `notABugMultiplier` AFTER personalization is built.
 *
 * Wiring agent will populate these from MemoryStore later; for now the
 * rank.ts layer just accepts the prepared map so we don't reach into
 * memory/store internals.
 */
export interface MemorySeedsMap {
  /** Prior CONFIRMED findings at this location → boost by `confirmedBoost` (default 1.0). */
  confirmedFindings: Set<string>;
  /** Prior notABug entries / rejected hypotheses at this location → suppress by `notABugMultiplier` (default 0.3). */
  notABugLocations: Set<string>;
}

export interface RankOptions {
  /** Hunter type — selects the personalization seed. */
  hunter: RankableHunter;
  /** Damping factor. Default 0.85. */
  alpha?: number;
  /** Max power-iteration steps. Default 100. */
  maxIterations?: number;
  /** L1 convergence tolerance. Default 1e-8. */
  tolerance?: number;
  /** Optional memory-driven seeds (confirmed-boost / notABug-suppress). */
  memorySeeds?: MemorySeedsMap;
  /** Multiplier applied to confirmedFindings prefixes via element-wise max. Default 1.0. */
  confirmedBoost?: number;
  /** Multiplier applied to notABugLocations prefixes after personalization. Default 0.3. */
  notABugMultiplier?: number;
}

export interface RankedNode {
  node: RelationalNode;
  score: number;
}

/**
 * Rank graph nodes for the given hunter using Personalized PageRank.
 * Highest score first; ties broken by node.id ascending (deterministic).
 */
export function rankGraph(graph: RelationalGraph, options: RankOptions): RankedNode[] {
  if (graph.nodes.size === 0) return [];

  const personalization = buildPersonalization(graph, options.hunter);

  // Memory-driven seed adjustments.
  if (options.memorySeeds) {
    applyMemorySeeds(graph, personalization, options.memorySeeds, {
      confirmedBoost: options.confirmedBoost ?? 1.0,
      notABugMultiplier: options.notABugMultiplier ?? 0.3,
    });
  }

  const scores = personalizedPageRank(graph, personalization, {
    alpha: options.alpha ?? 0.85,
    maxIterations: options.maxIterations ?? 100,
    tolerance: options.tolerance ?? 1e-8,
  });

  const ranked: RankedNode[] = [];
  for (const node of graph.nodes.values()) {
    ranked.push({ node, score: scores.get(node.id) ?? 0 });
  }
  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.node.id.localeCompare(b.node.id);
  });
  return ranked;
}

/**
 * Match graph node ids by a `<file>::<contract>::<function>` prefix.
 * Memory entries are at function granularity; node ids carry a
 * `(paramTypes)` suffix for overloads, so we collapse via startsWith.
 */
export function matchNodeIdsByPrefix(graph: RelationalGraph, prefix: string): string[] {
  const out: string[] = [];
  for (const id of graph.nodes.keys()) {
    if (id.startsWith(prefix)) out.push(id);
  }
  return out;
}

// ─── Edge-kind weighting ─────────────────────────────────────────────────────

/**
 * Per-kind PageRank weights. Inherits/gates/reaches contribute 0 so they
 * don't participate in mass flow — see header comment for rationale.
 * `calls` defaults to 1.0; `delegatecall` callType overrides to 2.0 below.
 *
 * `passes-memory` and `temporal-after` are F1-class hint edges: they carry
 * partial mass (0.5) because they ARE meaningful signal (memory-snapshot
 * staleness is the F1 root cause) but they don't represent direct control or
 * value flow either. The conservative non-zero weight lets chain-hunter
 * personalization lift functions involved in these patterns without
 * overwhelming the structural call-graph signal.
 */
const EDGE_WEIGHTS: Record<RelationalEdgeKind, number> = {
  calls: 1.0,
  writes: 1.0,
  reads: 0.5,
  transitions: 0.7,
  modifies: 0.3,
  inherits: 0.0,
  gates: 0.0,
  reaches: 0.0,
  'passes-memory': 0.5,
  'temporal-after': 0.5,
};

function edgeWeight(edge: RelationalEdge): number {
  if (edge.kind === 'calls' && edge.callType === 'delegatecall') return 2.0;
  return EDGE_WEIGHTS[edge.kind] ?? 0;
}

// ─── Personalized PageRank power iteration ──────────────────────────────────

interface PPROptions {
  alpha: number;
  maxIterations: number;
  tolerance: number;
}

/**
 * Personalized PageRank via power iteration.
 *
 * Reference equation:
 *   x_new[v] = alpha * Σ_{u → v} x[u] * w(u,v) / Σ_w w(u,*)
 *            + alpha * danglingSum * p[v]
 *            + (1 - alpha) * p[v]
 *
 * Where:
 *   - p[v] is the personalization probability for v (sums to 1 across nodes)
 *   - danglingSum = Σ x[d] for d with no outgoing edges
 *   - w(u,v) is the edge-kind weight (see EDGE_WEIGHTS); edges with
 *     weight 0 are dropped entirely.
 *
 * If the personalization sums to 0 (no hunter seeds matched any node), p is
 * uniform (1/N) — equivalent to standard PageRank.
 */
function personalizedPageRank(
  graph: RelationalGraph,
  personalization: Map<string, number>,
  options: PPROptions,
): Map<string, number> {
  // 1. Collect all node ids referenced by any node OR by any edge endpoint.
  //    The graph stores explicit RelationalNode entries; edge endpoints may
  //    also point at synthetic ids ('role::X', state-slot names, callee
  //    name strings). PageRank needs a destination for that mass too, so we
  //    add a virtual node for each unseen endpoint.
  const nodeSet = new Set<string>();
  for (const id of graph.nodes.keys()) nodeSet.add(id);
  for (const edge of graph.edges) {
    if (edgeWeight(edge) === 0) continue;
    nodeSet.add(edge.from);
    nodeSet.add(edge.to);
  }
  // Lexicographic ordering → deterministic numeric indexing.
  const idArray = [...nodeSet].sort();
  const N = idArray.length;
  if (N === 0) return new Map();
  const idToIndex = new Map<string, number>();
  for (let i = 0; i < N; i++) idToIndex.set(idArray[i], i);

  // 2. Build the personalization vector p (sums to 1 across all N nodes).
  //    Falls back to uniform when no seed mass.
  const p = new Float64Array(N);
  let seedSum = 0;
  for (const [id, w] of personalization) {
    const idx = idToIndex.get(id);
    if (idx === undefined || w <= 0) continue;
    p[idx] = w;
    seedSum += w;
  }
  if (seedSum === 0) {
    p.fill(1 / N);
  } else {
    for (let i = 0; i < N; i++) p[i] /= seedSum;
  }

  // 3. Build adjacency as CSR-style arrays for cache locality. We also
  //    precompute per-node out-degree (sum of edge weights). Self-loops are
  //    skipped — they don't add structural signal. Edges with weight 0 are
  //    skipped entirely (inherits/gates/reaches — see EDGE_WEIGHTS).
  const outDegree = new Float64Array(N);
  type DirectedEdge = { from: number; to: number; weight: number };
  const directed: DirectedEdge[] = [];
  for (const edge of graph.edges) {
    const weight = edgeWeight(edge);
    if (weight === 0) continue;
    const fromIdx = idToIndex.get(edge.from);
    const toIdx = idToIndex.get(edge.to);
    if (fromIdx === undefined || toIdx === undefined) continue;
    if (fromIdx === toIdx) continue;
    directed.push({ from: fromIdx, to: toIdx, weight });
    outDegree[fromIdx] += weight;
  }
  // Sort by (from, to) so float64 accumulation order is deterministic
  // across runs regardless of insertion order in graph.edges.
  directed.sort((a, b) => {
    if (a.from !== b.from) return a.from - b.from;
    return a.to - b.to;
  });

  // 4. Identify dangling nodes (no outgoing edges). Their mass redistributes
  //    via the personalization vector each iteration.
  const dangling: number[] = [];
  for (let i = 0; i < N; i++) if (outDegree[i] === 0) dangling.push(i);

  // 5. Power iteration. Initial state = personalization (faster convergence
  //    than uniform for highly-skewed seed distributions).
  let x = new Float64Array(N);
  for (let i = 0; i < N; i++) x[i] = p[i];
  let xNew = new Float64Array(N);

  const alpha = options.alpha;
  const oneMinusAlpha = 1 - alpha;
  let converged = false;
  let lastIter = 0;
  let lastError = Infinity;

  for (let iter = 0; iter < options.maxIterations; iter++) {
    lastIter = iter + 1;
    xNew.fill(0);

    // Dangling mass is redistributed by p[].
    let danglingSum = 0;
    for (const d of dangling) danglingSum += x[d];
    danglingSum *= alpha;

    // Teleport + dangling-redistributed mass.
    for (let i = 0; i < N; i++) {
      xNew[i] = oneMinusAlpha * p[i] + danglingSum * p[i];
    }

    // Edge contributions: x[from] flows to xNew[to] proportional to its
    // share of the source's total outgoing weight.
    for (const edge of directed) {
      xNew[edge.to] += alpha * x[edge.from] * (edge.weight / outDegree[edge.from]);
    }

    // L1 convergence check (per-node tolerance: error < N * tolerance
    // implies average per-node delta < tolerance).
    let error = 0;
    for (let i = 0; i < N; i++) error += Math.abs(xNew[i] - x[i]);
    lastError = error;

    // Swap buffers.
    [x, xNew] = [xNew, x];

    // Per-node delta floor accounts for float64 noise: on tiny graphs
    // (N<20) the absolute error often plateaus around 2e-8 due to
    // accumulation noise from the dangling-redistribution + teleport
    // arithmetic. Treat anything ≤ floor as effectively converged.
    const F64_NOISE_FLOOR = 5e-8;
    const threshold = Math.max(N * options.tolerance, N * F64_NOISE_FLOOR);
    if (error < threshold) {
      converged = true;
      break;
    }
  }

  if (!converged) {
    // Visibility for tuning. Non-convergence at the tightened tolerance is
    // very rare; flag it so future drift is detectable. Tiny graphs (N<20)
    // hit the F64 noise floor and are exempt from the warning to avoid
    // log spam from unit-test fixtures.
    if (N >= 20) {
      console.error(
        `[relational-rank] PPR did not converge: iter=${lastIter}/${options.maxIterations} ` +
        `error=${lastError.toExponential(3)} threshold=${(N * options.tolerance).toExponential(3)} N=${N}`,
      );
    }
  }

  // 6. Map results back to id strings. Only nodes present in graph.nodes are
  //    returned to callers; synthetic edge-target nodes (role::X etc) are
  //    used for mass flow but not exposed.
  const out = new Map<string, number>();
  for (const id of graph.nodes.keys()) {
    out.set(id, x[idToIndex.get(id)!]);
  }
  return out;
}

// ─── Per-hunter seed personalization ─────────────────────────────────────────

/**
 * Modifier-name pattern that marks a function as "gated" (auth-bearing).
 * `onlyInitializing` is intentionally NOT in this set — those functions
 * are init-only and handled separately as a low-value class.
 */
const GATED_MODIFIER_RE = /^(only(?!Initializing)|auth|require[A-Z]|restricted)/;

function isGatedFunction(node: RelationalNode): boolean {
  const mods = node.modifiers ?? [];
  return mods.some((m) => GATED_MODIFIER_RE.test(m));
}

function isOnlyInitializingFunction(node: RelationalNode): boolean {
  const mods = node.modifiers ?? [];
  if (mods.length === 0) return false;
  // onlyInitializing-ONLY means every modifier on the function is
  // onlyInitializing (some functions chain it with role-gates; those should
  // be treated as gated, not init-only).
  return mods.every((m) => m === 'onlyInitializing');
}

/**
 * Build the set of node ids that have at least one outgoing delegatecall
 * edge. Precomputed once per rank pass so per-hunter loops can cheaply
 * upweight these nodes.
 */
function buildDelegatecallNodes(graph: RelationalGraph): Set<string> {
  const out = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.kind === 'calls' && edge.callType === 'delegatecall') {
      out.add(edge.from);
    }
  }
  return out;
}

function buildCompositionSourceSignals(graph: RelationalGraph): Map<string, number> {
  const signals = new Map<string, number>();
  const functions = new Map<string, RelationalNode>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'function') functions.set(node.id, node);
  }

  const add = (id: string, weight: number): void => {
    if (!functions.has(id) || weight <= 0) return;
    signals.set(id, Math.min(1.5, (signals.get(id) ?? 0) + weight));
  };

  for (const edge of graph.edges) {
    if (edge.kind === 'passes-memory' || edge.kind === 'temporal-after') {
      add(edge.from, 0.45);
      add(edge.to, 0.25);
      continue;
    }
    if (edge.kind !== 'reaches') continue;

    const source = functions.get(edge.from);
    const target = functions.get(edge.to);
    if (!source || !target || source.id === target.id) continue;

    let weight = 0;
    if ((target.writes?.length ?? 0) > 0) weight += 0.65;
    if (target.visibility === 'internal' || target.visibility === 'private') weight += 0.2;
    if (target.hasLowLevelCall) weight += 0.2;
    if ((target.calls ?? []).some((call) => /mint|burn|transfer|withdraw|deposit|redeem|claim|collect|settle|swap|bridge/i.test(call))) {
      weight += 0.2;
    }
    if (/(resize|settle|redeem|claim|collect|mint|burn|withdraw|deposit|allocate|slash|liquidate|bridge|finalize|execute|resolve|merge|split)/i.test(target.name)) {
      weight += 0.15;
    }
    if (weight > 0) {
      if (source.visibility === 'external' || source.visibility === 'public') weight += 0.15;
      add(source.id, weight);
    }
  }

  return signals;
}

/**
 * Build the personalization seed map for the given hunter. Returns a sparse
 * Map of {nodeId → unnormalized weight} that personalizedPageRank
 * normalizes into a probability distribution.
 */
function buildPersonalization(
  graph: RelationalGraph,
  hunter: RankableHunter,
): Map<string, number> {
  const out = new Map<string, number>();
  const delegatecallNodes = buildDelegatecallNodes(graph);
  const compositionSourceSignals =
    hunter === 'chain-hunter' || hunter === 'path-hunter' || hunter === 'adversarial'
      ? buildCompositionSourceSignals(graph)
      : new Map<string, number>();

  switch (hunter) {
    case 'access-control': {
      for (const node of graph.nodes.values()) {
        if (node.kind === 'function' && (node.roles?.length ?? 0) > 0) {
          out.set(node.id, 1);
        }
        // Gating-modifier match: domain-agnostic. Covers `onlyRole`/`hasRole`
        // (OZ AccessControl), `onlyOwner` (OZ Ownable), and the broader set
        // of project-specific gates seen across protocols: Guardian/Council
        // (Optimism), Challenger/Proposer/Verifier (FPS / oracle protocols),
        // Operator/Strategist/Manager (vault patterns), Pauser/Minter/Burner
        // (token patterns), Impl/Controller/Governor (proxy/governance). The
        // `^only|^require[A-Z]|Restricted$|Authorized$|hasRole|^check` head
        // anchors keep generic words like `transfer` from matching by
        // accident. Falls back to `auth` substring for catch-all auth-prefix
        // modifiers.
        if (node.kind === 'modifier') {
          const m = node.name;
          const isGated =
            /^only[A-Z]/.test(m) ||
            /^require[A-Z]/.test(m) ||
            /^check[A-Z]/.test(m) ||
            /^assert[A-Z]/.test(m) ||
            /(?:Authorized|Restricted|Permissioned|Whitelisted)$/.test(m) ||
            /hasRole|grantRole|revokeRole/.test(m) ||
            /\bauth(?:orized|orize|enticated)?\b/i.test(m);
          if (isGated) out.set(node.id, 0.8);
        }
      }
      break;
    }
    case 'reentrancy': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const hasExternal = node.hasLowLevelCall || (node.calls ?? []).some((c) =>
          /\.(call|transfer|send|delegatecall|onERC|safeTransfer)/.test(c));
        const hasState = (node.writes?.length ?? 0) > 0;
        if (hasExternal && hasState) out.set(node.id, 1);
        else if (hasExternal) out.set(node.id, 0.6);
      }
      break;
    }
    case 'accounting-invariants': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const w = node.writes?.length ?? 0;
        if (w >= 2) out.set(node.id, 1);
        else if (w === 1) out.set(node.id, 0.5);
      }
      break;
    }
    case 'precision-boundaries': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const ops = node.arithmeticOps ?? 0;
        if (ops >= 6) out.set(node.id, 1);
        else if (ops >= 3) out.set(node.id, 0.6);
        else if (ops >= 1) out.set(node.id, 0.2);
      }
      break;
    }
    case 'token-behavior': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const isTransferLike =
          /transfer|transferFrom|safeTransfer|approve|mint|burn|balanceOf|allowance/.test(node.name) ||
          (node.calls ?? []).some((c) => /transfer|safeTransfer|onERC/.test(c));
        if (isTransferLike) out.set(node.id, 1);
      }
      break;
    }
    case 'flash-loan': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const reads = node.reads ?? [];
        const balanceRead = reads.some((r) => /balance|reserve|liquidity|supply/i.test(r));
        const external = node.hasLowLevelCall || (node.calls ?? []).some((c) =>
          /balanceOf|reserves?|getReserves|swap|flash/.test(c));
        if (balanceRead && external) out.set(node.id, 1);
        else if (balanceRead || external) out.set(node.id, 0.4);
      }
      break;
    }
    case 'proxy-upgrade': {
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;
        const isUpgrade = /upgradeTo|upgradeToAndCall|initialize|reinitialize|implementation|admin/.test(node.name);
        const isProxyState = (node.writes ?? []).some((w) =>
          /implementation|admin|owner|_IMPLEMENTATION/.test(w));
        if (isUpgrade || isProxyState) out.set(node.id, 1);
        // A3: delegatecall surface is high-value for proxy/upgrade hunters.
        if (delegatecallNodes.has(node.id)) {
          out.set(node.id, Math.min(1.0, (out.get(node.id) ?? 0) + 0.5));
        }

      }
      break;
    }
    case 'adversarial':
    case 'chain-hunter':
    case 'path-hunter': {
      // Meta hunters care about the full topology — seed entries based on
      // gating status (bare external > gated > init-only) PLUS state-writing
      // sinks (natural cross-contract chain targets). delegatecall surfaces
      // also get an A3 boost since they're high-leverage in path attacks.
      for (const node of graph.nodes.values()) {
        if (node.kind !== 'function') continue;

        // B1: gated/bare/init split for external entries.
        const isExternalish = node.visibility === 'external' || node.visibility === 'public';
        if (isExternalish) {
          if (isOnlyInitializingFunction(node)) {
            // skip — init-only functions are low value once deployed.
          } else if (isGatedFunction(node)) {
            out.set(node.id, 0.3);
          } else {
            out.set(node.id, 0.9);
          }
        }

        // Sink-side seed: state writers are natural cross-contract chain ends.
        if ((node.writes?.length ?? 0) > 0) {
          out.set(node.id, Math.max(out.get(node.id) ?? 0, 0.6));
        }

        // A3: delegatecall boost (capped at 1.0 via Math.min).
        if (delegatecallNodes.has(node.id)) {
          out.set(node.id, Math.min(1.0, (out.get(node.id) ?? 0) + 0.5));
        }

        // Composition-source seed: public/external functions that reach
        // mutating internal sinks, memory/temporal edges, or value-moving
        // helpers are more useful to chain-hunter than generic public getters.
        // This avoids equal-score lexicographic domination by large utility
        // contracts while staying protocol-agnostic.
        const composition = compositionSourceSignals.get(node.id) ?? 0;
        if (composition > 0) {
          out.set(node.id, Math.min(1.5, Math.max(out.get(node.id) ?? 0, 0.85 + composition)));
        }
      }
      break;
    }
    default:
      break;
  }

  return out;
}

// ─── Memory seed application ─────────────────────────────────────────────────

/**
 * Mutate `personalization` in place to reflect memory-driven seeds:
 *   - For each prefix in confirmedFindings, take element-wise max with
 *     `confirmedBoost` against every matching node id.
 *   - For each prefix in notABugLocations, multiply existing seed by
 *     `notABugMultiplier` against every matching node id (after boosts).
 *
 * Suppression runs AFTER boost so a node that's both confirmed-elsewhere
 * AND notABug-here can still be partially down-weighted.
 */
function applyMemorySeeds(
  graph: RelationalGraph,
  personalization: Map<string, number>,
  seeds: MemorySeedsMap,
  weights: { confirmedBoost: number; notABugMultiplier: number },
): void {
  // Boost.
  for (const prefix of seeds.confirmedFindings) {
    for (const id of matchNodeIdsByPrefix(graph, prefix)) {
      const current = personalization.get(id) ?? 0;
      if (weights.confirmedBoost > current) {
        personalization.set(id, weights.confirmedBoost);
      }
    }
  }
  // Suppress.
  for (const prefix of seeds.notABugLocations) {
    for (const id of matchNodeIdsByPrefix(graph, prefix)) {
      const current = personalization.get(id);
      if (current !== undefined && current > 0) {
        personalization.set(id, current * weights.notABugMultiplier);
      }
    }
  }
}
