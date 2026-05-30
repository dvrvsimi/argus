/**
 * Layer 2 — Relational graph augmentation.
 *
 * Adds security-specific edges on top of the base call/storage graph:
 *
 *   1. Trust-domain edges — resolve `onlyRole(ROLE_X)` modifier args and
 *      back-link to static `_grantRole(ROLE_X, holder)` calls so hunters
 *      see "who can reach which function". Excludes `hasRole(...)` since
 *      that's a CHECK, not a GRANT.
 *
 *   2. State-machine transitions — for each storage variable that is
 *      mutated by ≥2 distinct functions, record the transition set. Note:
 *      this is "frequently-mutated state", not strictly "enum-like" — we
 *      don't enforce that the variable is enum-typed because the regex
 *      extractor doesn't have type info.
 *
 *   3. Cross-contract reachability — bounded BFS (default depth 4) from
 *      each external entry-point. Resolves callees by (contract, name)
 *      when the call is qualified, or by (sourceContract + ancestors, name)
 *      when the call is bare — this avoids the prior global name-collision
 *      blowup where every `transfer()` reached every other `transfer()`.
 */

import type {
  RelationalEdge,
  RelationalGraph,
  RelationalNode,
  RoleEdge,
  StateMachineRecord,
} from '../types/index.js';

export interface AugmentOptions {
  files: Array<{ path: string; content: string }>;
  /** Max BFS depth for reachability edges. Default 4. */
  reachabilityDepth?: number;
  /** Cap on reachability edges per source to avoid quadratic blow-up. */
  maxReachEdgesPerSource?: number;
}

export function augmentGraph(graph: RelationalGraph, options: AugmentOptions): RelationalGraph {
  augmentRoles(graph, options.files);
  augmentStateMachines(graph);
  augmentReachability(graph, options.reachabilityDepth ?? 4, options.maxReachEdgesPerSource ?? 64);
  return graph;
}

// ─── Roles ───────────────────────────────────────────────────────────────────

// Only true grants. `hasRole` is a CHECK (returns bool, no state mutation)
// and recording its second argument as a "holder" pollutes the catalog.
const ROLE_GRANT_RE =
  /(?:_grantRole|grantRole|_setupRole|_setRoleAdmin)\s*\(\s*([A-Z_][A-Z0-9_]*|[\w.]+)\s*,\s*([^)]+)\)/g;

function augmentRoles(graph: RelationalGraph, files: Array<{ path: string; content: string }>): void {
  graph.roleMap = graph.roleMap ?? [];

  const roleHolders = new Map<string, Set<string>>();
  for (const file of files) {
    if (!file.path.endsWith('.sol')) continue;
    for (const m of file.content.matchAll(ROLE_GRANT_RE)) {
      const role = m[1].trim();
      const holder = m[2].trim();
      const set = roleHolders.get(role) ?? new Set();
      set.add(holder);
      roleHolders.set(role, set);
    }
  }

  const seenRoleEdgeKeys = new Set<string>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function') continue;
    if (!node.roles || node.roles.length === 0) continue;
    for (const role of node.roles) {
      const holders = [...(roleHolders.get(role) ?? new Set<string>())];
      const edge: RoleEdge = {
        functionId: node.id,
        role,
        staticHolders: holders,
      };
      const key = `${node.id}::${role}`;
      if (seenRoleEdgeKeys.has(key)) continue;
      seenRoleEdgeKeys.add(key);
      graph.roleMap.push(edge);
      graph.edges.push({ from: node.id, to: `role::${role}`, kind: 'gates' });
    }
  }
}

// ─── State machines ──────────────────────────────────────────────────────────

/**
 * Compute the inheritance closure for a contract (the contract itself plus
 * all transitive `inherits` ancestors). Memoized across calls via `cache`.
 * Exported via the function-local lambdas in augmentStateMachines and
 * augmentReachability — kept module-private here.
 */
function buildAncestors(
  graph: RelationalGraph,
): (contract: string) => Set<string> {
  const cache = new Map<string, Set<string>>();
  function ancestorsOf(contract: string, visited = new Set<string>()): Set<string> {
    const cached = cache.get(contract);
    if (cached) return cached;
    const out = new Set<string>();
    out.add(contract);
    if (visited.has(contract)) return out;
    visited.add(contract);
    for (const node of graph.nodes.values()) {
      if (node.kind === 'contract' && node.contract === contract) {
        for (const base of node.inherits ?? []) {
          for (const a of ancestorsOf(base, visited)) out.add(a);
        }
      }
    }
    cache.set(contract, out);
    return out;
  }
  return ancestorsOf;
}

function augmentStateMachines(graph: RelationalGraph): void {
  graph.stateMachines = graph.stateMachines ?? [];

  // Index state-variable declarations by (contract, name) so we can confirm
  // a given (ancestor-contract, var) tuple actually owns the storage slot
  // before attributing a derived contract's write to it.
  const varNodes = new Map<string, RelationalNode>();
  // Also keep a set of var-names declared per contract for fast lookup.
  const varsByContract = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'variable' && node.contract) {
      varNodes.set(`${node.contract}::${node.name}`, node);
      const set = varsByContract.get(node.contract) ?? new Set<string>();
      set.add(node.name);
      varsByContract.set(node.contract, set);
    }
  }

  const ancestorsOf = buildAncestors(graph);

  // Index writes under EACH ancestor contract that declares a state-var of
  // that name. So if Base declares `balances` and Derived (extends Base)
  // writes `balances`, the writer is registered under `Base::balances` (the
  // true owner of the slot) — not lost under `Derived::balances` where there
  // is no slot to pair with.
  const writeIndex = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    const scopes = ancestorsOf(node.contract);
    for (const w of node.writes ?? []) {
      for (const owner of scopes) {
        const declSet = varsByContract.get(owner);
        // The function's own contract is always a valid scope even if the
        // var isn't formally declared there (the regex extractor may miss
        // some declarations); ancestor scopes require an explicit declaration
        // before we attribute the write there.
        if (owner === node.contract || (declSet && declSet.has(w))) {
          const key = `${owner}::${w}`;
          const set = writeIndex.get(key) ?? new Set();
          set.add(node.id);
          writeIndex.set(key, set);
        }
      }
    }
  }

  const seen = new Set<string>();
  for (const [key, fnIds] of writeIndex.entries()) {
    if (fnIds.size < 2) continue;
    if (seen.has(key)) continue;
    seen.add(key);
    const [contract, variable] = key.split('::', 2);
    const record: StateMachineRecord = {
      variable,
      contract,
      transitionFunctions: [...fnIds].sort(),
    };
    graph.stateMachines.push(record);
    for (const fid of fnIds) {
      graph.edges.push({ from: fid, to: `state::${contract}::${variable}`, kind: 'transitions' });
    }
  }
}

// ─── Reachability ────────────────────────────────────────────────────────────

/**
 * Scope-aware adjacency: resolve each call edge to the most likely target(s)
 * given the call's source-contract context.
 *
 *   - Qualified `Contract.method`: look up function nodes by exact
 *     (contract, name) tuple.
 *   - Bare `method`: look up within (sourceContract, sourceContract's
 *     ancestors via `inherits`). Does NOT spray across all same-named
 *     functions in the repo (the prior bug).
 *   - Storage hits / role / state synthetic targets: skipped.
 */
function augmentReachability(graph: RelationalGraph, depth: number, maxPerSource: number): void {
  // Build the (contract, name) → node-id index and the inheritance closure
  // so we can resolve bare calls to the source contract's MRO.
  const fnByQualified = new Map<string, RelationalNode[]>();
  const fnByContract = new Map<string, Map<string, RelationalNode[]>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    const qKey = `${node.contract}::${node.name}`;
    const qList = fnByQualified.get(qKey) ?? [];
    qList.push(node);
    fnByQualified.set(qKey, qList);
    const cMap = fnByContract.get(node.contract) ?? new Map<string, RelationalNode[]>();
    const cList = cMap.get(node.name) ?? [];
    cList.push(node);
    cMap.set(node.name, cList);
    fnByContract.set(node.contract, cMap);
  }

  // Inheritance closure: contractName → set of all ancestor contract names.
  const inheritsClosure = new Map<string, Set<string>>();
  function ancestorsOf(contract: string, visited = new Set<string>()): Set<string> {
    const cached = inheritsClosure.get(contract);
    if (cached) return cached;
    const out = new Set<string>();
    out.add(contract);
    if (visited.has(contract)) return out;
    visited.add(contract);
    for (const node of graph.nodes.values()) {
      if (node.kind === 'contract' && node.contract === contract) {
        for (const base of node.inherits ?? []) {
          for (const a of ancestorsOf(base, visited)) out.add(a);
        }
      }
    }
    inheritsClosure.set(contract, out);
    return out;
  }

  const sourceContractOf = new Map<string, string | undefined>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'function') sourceContractOf.set(node.id, node.contract ?? undefined);
  }

  const adjacency = new Map<string, Set<string>>();
  for (const edge of graph.edges) {
    if (edge.kind !== 'calls') continue;
    const fromContract = sourceContractOf.get(edge.from);
    const set = adjacency.get(edge.from) ?? new Set<string>();

    if (edge.to.includes('.')) {
      // Qualified: "Contract.method" or "var.method". For the var-prefix case
      // we can't resolve without type info — try matching as a contract first.
      const [maybeContract, method] = edge.to.split('.', 2);
      const targets = fnByQualified.get(`${maybeContract}::${method}`);
      if (targets) for (const t of targets) set.add(t.id);
      // No fuzzy fallback — prior behavior of spraying to all same-named
      // functions caused the convergent-hunter false-positive class.
    } else {
      // Bare: look up only in the source contract + its ancestors.
      const ancestors = fromContract ? ancestorsOf(fromContract) : new Set<string>();
      for (const cname of ancestors) {
        const cMap = fnByContract.get(cname);
        if (!cMap) continue;
        const candidates = cMap.get(edge.to);
        if (!candidates) continue;
        for (const c of candidates) set.add(c.id);
      }
    }

    if (set.size > 0) adjacency.set(edge.from, set);
  }

  // Pick external/public functions as BFS roots.
  const roots: RelationalNode[] = [];
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function') continue;
    if (node.visibility === 'public' || node.visibility === 'external') {
      roots.push(node);
    }
  }

  const reachEdges: RelationalEdge[] = [];
  for (const root of roots) {
    const visited = new Set<string>([root.id]);
    let frontier = new Set<string>([root.id]);
    let added = 0;
    for (let d = 0; d < depth && frontier.size > 0; d++) {
      const next = new Set<string>();
      for (const f of frontier) {
        for (const nb of adjacency.get(f) ?? []) {
          if (visited.has(nb)) continue;
          visited.add(nb);
          next.add(nb);
          if (nb !== root.id) {
            reachEdges.push({ from: root.id, to: nb, kind: 'reaches' });
            added++;
            if (added >= maxPerSource) break;
          }
        }
        if (added >= maxPerSource) break;
      }
      if (added >= maxPerSource) break;
      frontier = next;
    }
  }
  graph.edges.push(...reachEdges);
}
