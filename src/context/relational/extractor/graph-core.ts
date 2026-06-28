import type {
  RelationalEdge,
  RelationalGraph,
  RelationalNode,
} from '../../../types/index.js';

export function emptyGraph(
  extractor: RelationalGraph['extractor'] = 'empty',
): RelationalGraph {
  return {
    nodes: new Map(),
    edges: [],
    roleMap: [],
    stateMachines: [],
    extractor,
  };
}

export function mergeGraphs(
  graphs: RelationalGraph[],
  fileExtractors?: Record<string, 'slither' | 'fallback'>,
): RelationalGraph {
  const merged = emptyGraph('merged');
  for (const graph of graphs) {
    for (const [id, node] of graph.nodes) {
      const existing = merged.nodes.get(id);
      if (!existing) {
        merged.nodes.set(id, node);
        continue;
      }
      merged.nodes.set(id, mergeNode(existing, node));
    }
    merged.edges.push(...graph.edges);
    if (graph.roleMap) merged.roleMap!.push(...graph.roleMap);
    if (graph.stateMachines) merged.stateMachines!.push(...graph.stateMachines);
  }
  if (fileExtractors) merged.fileExtractors = fileExtractors;
  merged.edges = dedupeEdges(merged.edges);
  return merged;
}

function mergeNode(left: RelationalNode, right: RelationalNode): RelationalNode {
  const leftTemporal = left.temporalOrdering ?? [];
  const rightTemporal = right.temporalOrdering ?? [];
  const temporal = leftTemporal.length >= rightTemporal.length ? leftTemporal : rightTemporal;
  return {
    ...left,
    ...right,
    modifiers: dedupStr([...(left.modifiers ?? []), ...(right.modifiers ?? [])]),
    roles: dedupStr([...(left.roles ?? []), ...(right.roles ?? [])]),
    reads: dedupStr([...(left.reads ?? []), ...(right.reads ?? [])]),
    writes: dedupStr([...(left.writes ?? []), ...(right.writes ?? [])]),
    calls: dedupStr([...(left.calls ?? []), ...(right.calls ?? [])]),
    inherits: dedupStr([...(left.inherits ?? []), ...(right.inherits ?? [])]),
    arithmeticOps: Math.max(left.arithmeticOps ?? 0, right.arithmeticOps ?? 0),
    hasLowLevelCall: Boolean(left.hasLowLevelCall || right.hasLowLevelCall),
    requires: dedupStr([...(left.requires ?? []), ...(right.requires ?? [])]).sort(),
    temporalOrdering: temporal,
  };
}

function dedupStr(items: string[]): string[] {
  return [...new Set(items)];
}

function dedupeEdges(edges: RelationalEdge[]): RelationalEdge[] {
  const seen = new Set<string>();
  const out: RelationalEdge[] = [];
  for (const edge of edges) {
    const key = `${edge.from}>>${edge.kind}:${edge.callType ?? ''}>>${edge.to}@${edge.line ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(edge);
  }
  return out;
}

export function graphToJSON(graph: RelationalGraph): unknown {
  return {
    nodes: [...graph.nodes.values()],
    edges: graph.edges,
    roleMap: graph.roleMap ?? [],
    stateMachines: graph.stateMachines ?? [],
    extractor: graph.extractor,
    fileExtractors: graph.fileExtractors,
  };
}

export function graphFromJSON(json: unknown): RelationalGraph {
  const obj = json as {
    nodes?: RelationalNode[];
    edges?: RelationalEdge[];
    roleMap?: RelationalGraph['roleMap'];
    stateMachines?: RelationalGraph['stateMachines'];
    extractor?: RelationalGraph['extractor'];
    fileExtractors?: RelationalGraph['fileExtractors'];
  };
  const graph = emptyGraph(obj.extractor ?? 'merged');
  for (const node of obj.nodes ?? []) graph.nodes.set(node.id, node);
  graph.edges = obj.edges ?? [];
  graph.roleMap = obj.roleMap ?? [];
  graph.stateMachines = obj.stateMachines ?? [];
  graph.fileExtractors = obj.fileExtractors;
  return graph;
}
