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
} from '../../types/index.js';
import {
  buildCallResolutionIndex,
  resolveCallEdgeTargets,
} from './call-resolution.js';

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
  augmentStandardTokenInterfaces(graph);
  augmentReachability(
    graph,
    options.files,
    options.reachabilityDepth ?? 4,
    options.maxReachEdgesPerSource ?? 64,
  );
  return graph;
}

const ERC20_STANDARD_METHODS = [
  { name: 'totalSupply', signature: 'totalSupply()' },
  { name: 'balanceOf', signature: 'balanceOf(address)' },
  { name: 'transfer', signature: 'transfer(address,uint256)' },
  { name: 'allowance', signature: 'allowance(address,address)' },
  { name: 'approve', signature: 'approve(address,uint256)' },
  { name: 'transferFrom', signature: 'transferFrom(address,address,uint256)' },
] as const;

function augmentStandardTokenInterfaces(graph: RelationalGraph): void {
  for (const node of [...graph.nodes.values()]) {
    if (node.kind !== 'contract' || !node.contract) continue;
    if (!isTokenLikeContract(node)) continue;
    for (const method of ERC20_STANDARD_METHODS) {
      if (hasContractMethod(graph, node.contract, method.name)) continue;
      const id = `[standard:erc20]::${node.contract}::${method.signature}`;
      graph.nodes.set(id, {
        id,
        file: '[standard:erc20]',
        contract: node.contract,
        name: method.name,
        kind: 'function',
        signature: method.signature,
        visibility: 'external',
        reads: [],
        writes: [],
        calls: [],
        temporalOrdering: [],
      });
    }
  }
}

function isTokenLikeContract(node: RelationalNode): boolean {
  const name = node.contract ?? node.name;
  if (name === 'IERC20' || name === 'IERC20Upgradeable') return true;
  if (node.contractType !== 'interface') return false;
  return (node.inherits ?? []).some((base) => base === 'IERC20' || base === 'IERC20Upgradeable');
}

function hasContractMethod(graph: RelationalGraph, contract: string, method: string): boolean {
  for (const node of graph.nodes.values()) {
    if (node.kind === 'function' && node.contract === contract && node.name === method) return true;
  }
  return false;
}

const ROLE_GRANT_RE =
  /(?:_grantRole|grantRole|_setupRole)\s*\(\s*([A-Z_][A-Z0-9_]*|[\w.]+)\s*,\s*([^)]+)\)/g;

function stripCommentsAndStrings(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/.*$/gm, ' ')
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

function augmentRoles(graph: RelationalGraph, files: Array<{ path: string; content: string }>): void {
  graph.roleMap = graph.roleMap ?? [];

  const roleHolders = new Map<string, Set<string>>();
  for (const file of files) {
    if (!file.path.endsWith('.sol')) continue;
    const sanitized = stripCommentsAndStrings(file.content);
    for (const m of sanitized.matchAll(ROLE_GRANT_RE)) {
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

  const varsByContract = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'variable' || !node.contract) continue;
    const set = varsByContract.get(node.contract) ?? new Set<string>();
    set.add(node.name);
    varsByContract.set(node.contract, set);
  }

  const ancestorsOf = buildAncestors(graph);
  const writeIndex = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    const scopes = ancestorsOf(node.contract);
    for (const write of node.writes ?? []) {
      const canonical = parseStateKey(write);
      if (canonical) {
        const declSet = varsByContract.get(canonical.contract);
        let owner = canonical.contract;
        if (!declSet?.has(canonical.variable)) {
          owner = [...scopes].find((scope) => varsByContract.get(scope)?.has(canonical.variable)) ?? '';
          if (!owner) continue;
        }
        const key = `${owner}::${canonical.variable}`;
        const set = writeIndex.get(key) ?? new Set();
        set.add(node.id);
        writeIndex.set(key, set);
        continue;
      }
      for (const owner of scopes) {
        const declSet = varsByContract.get(owner);
        if (declSet && declSet.has(write)) {
          const key = `${owner}::${write}`;
          const set = writeIndex.get(key) ?? new Set();
          set.add(node.id);
          writeIndex.set(key, set);
        }
      }
    }
  }

  const seen = new Set<string>();
  for (const [key, fnIds] of writeIndex.entries()) {
    if (fnIds.size < 2 || seen.has(key)) continue;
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

function parseStateKey(value: string): { contract: string; variable: string } | null {
  const match = value.match(/^state::([^:]+)::(.+)$/);
  return match ? { contract: match[1], variable: match[2] } : null;
}

function augmentReachability(
  graph: RelationalGraph,
  _files: Array<{ path: string; content: string }>,
  depth: number,
  maxPerSource: number,
): void {
  const resolutionIndex = buildCallResolutionIndex(graph);

  const adjacency = new Map<string, Set<string>>();
  for (const edge of graph.edges) {
    if (edge.kind !== 'calls') continue;
    const set = adjacency.get(edge.from) ?? new Set<string>();
    const resolution = resolveCallEdgeTargets(edge, resolutionIndex);
    for (const target of resolution.targets) set.add(target);

    if (set.size > 0) adjacency.set(edge.from, set);
  }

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
    for (let currentDepth = 0; currentDepth < depth && frontier.size > 0; currentDepth++) {
      const next = new Set<string>();
      for (const source of frontier) {
        for (const neighbor of adjacency.get(source) ?? []) {
          if (visited.has(neighbor)) continue;
          visited.add(neighbor);
          next.add(neighbor);
          if (neighbor !== root.id) {
            reachEdges.push({ from: root.id, to: neighbor, kind: 'reaches' });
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
