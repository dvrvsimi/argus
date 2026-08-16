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
    structTypes: {},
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
    merged.structTypes = mergeStructTypes(merged.structTypes, graph.structTypes);
  }
  if (fileExtractors) merged.fileExtractors = fileExtractors;
  merged.edges = dedupeEdges(merged.edges);
  expandMemberTypesWithStructs(merged);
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
    returnTypes: dedupStr([...(left.returnTypes ?? []), ...(right.returnTypes ?? [])]),
    reads: dedupStr([...(left.reads ?? []), ...(right.reads ?? [])]),
    writes: dedupStr([...(left.writes ?? []), ...(right.writes ?? [])]),
    calls: dedupStr([...(left.calls ?? []), ...(right.calls ?? [])]),
    controlFacts: dedupeControlFacts([...(left.controlFacts ?? []), ...(right.controlFacts ?? [])]),
    inherits: dedupStr([...(left.inherits ?? []), ...(right.inherits ?? [])]),
    arithmeticOps: Math.max(left.arithmeticOps ?? 0, right.arithmeticOps ?? 0),
    hasLowLevelCall: Boolean(left.hasLowLevelCall || right.hasLowLevelCall),
    requires: dedupStr([...(left.requires ?? []), ...(right.requires ?? [])]).sort(),
    memberTypes: mergeRecordOfString(left.memberTypes, right.memberTypes),
    usingFor: mergeUsingFor(left.usingFor, right.usingFor),
    temporalOrdering: temporal,
    semanticSummary: mergeSemanticSummary(left.semanticSummary, right.semanticSummary),
  };
}

function dedupStr(items: string[]): string[] {
  return [...new Set(items)];
}

function mergeRecordOfString(
  left: RelationalNode['memberTypes'],
  right: RelationalNode['memberTypes'],
): RelationalNode['memberTypes'] {
  const merged = { ...(left ?? {}), ...(right ?? {}) };
  return Object.keys(merged).length > 0 ? merged : undefined;
}

function mergeUsingFor(
  left: RelationalNode['usingFor'],
  right: RelationalNode['usingFor'],
): RelationalNode['usingFor'] {
  const merged: Record<string, string[]> = {};
  for (const [typeKey, libraries] of Object.entries(left ?? {})) {
    merged[typeKey] = dedupStr([...(merged[typeKey] ?? []), ...libraries]);
  }
  for (const [typeKey, libraries] of Object.entries(right ?? {})) {
    merged[typeKey] = dedupStr([...(merged[typeKey] ?? []), ...libraries]);
  }
  return Object.keys(merged).length > 0 ? merged : undefined;
}

function mergeStructTypes(
  left: RelationalGraph['structTypes'],
  right: RelationalGraph['structTypes'],
): RelationalGraph['structTypes'] {
  const merged: Record<string, Record<string, string>> = { ...(left ?? {}) };
  for (const [structName, fields] of Object.entries(right ?? {})) {
    merged[structName] = { ...(merged[structName] ?? {}), ...fields };
  }
  return Object.keys(merged).length > 0 ? merged : {};
}

function expandMemberTypesWithStructs(graph: RelationalGraph): void {
  const structTypes = graph.structTypes ?? {};
  if (Object.keys(structTypes).length === 0) return;
  for (const node of graph.nodes.values()) {
    if (!node.memberTypes || Object.keys(node.memberTypes).length === 0) continue;
    const expanded = { ...node.memberTypes };
    for (const [memberKey, memberType] of Object.entries(node.memberTypes)) {
      seedStructMemberTypes(expanded, memberKey, memberType, structTypes);
    }
    node.memberTypes = expanded;
  }
}

function seedStructMemberTypes(
  memberTypes: Record<string, string>,
  key: string,
  typeName: string,
  structTypes: Record<string, Record<string, string>>,
  maxDepth = 4,
): void {
  if (maxDepth <= 0) return;
  const fields = structTypes[typeName];
  if (!fields) return;
  for (const [fieldName, fieldType] of Object.entries(fields)) {
    const path = `${key}.${fieldName}`;
    if (!memberTypes[path]) memberTypes[path] = fieldType;
    seedStructMemberTypes(memberTypes, path, fieldType, structTypes, maxDepth - 1);
  }
}

function dedupeControlFacts(items: NonNullable<RelationalNode['controlFacts']>): NonNullable<RelationalNode['controlFacts']> | undefined {
  const seen = new Set<string>();
  const out: NonNullable<RelationalNode['controlFacts']> = [];
  for (const item of items) {
    const key = `${item.subjectKind}:${item.subject}:${item.line ?? ''}:${item.actor}:${item.strength}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out.length > 0 ? out.slice(0, 48) : undefined;
}

function mergeSemanticSummary(
  left: RelationalNode['semanticSummary'],
  right: RelationalNode['semanticSummary'],
): RelationalNode['semanticSummary'] {
  if (!left) return right;
  if (!right) return left;
  const operations = dedupeSemanticOperations([...(left.operations ?? []), ...(right.operations ?? [])]);
  const guards = [...(left.guards ?? []), ...(right.guards ?? [])]
    .filter((guard, index, all) => all.findIndex((other) => other.id === guard.id) === index);
  const stateTransitions = [...(left.stateTransitions ?? []), ...(right.stateTransitions ?? [])]
    .filter((transition, index, all) =>
      all.findIndex((other) =>
        other.variable === transition.variable &&
        other.to === transition.to &&
        other.line === transition.line
      ) === index);
  return {
    extractor: 'slither-semantic',
    nodeIds: dedupStr([...(left.nodeIds ?? []), ...(right.nodeIds ?? [])]),
    cfgNodeCount: Math.max(left.cfgNodeCount, right.cfgNodeCount),
    operationCount: operations.length,
    externalCallCount: Math.max(left.externalCallCount, right.externalCallCount),
    lowLevelCallCount: Math.max(left.lowLevelCallCount, right.lowLevelCallCount),
    valueMovementCount: Math.max(left.valueMovementCount, right.valueMovementCount),
    guardCount: guards.length,
    transitionCount: stateTransitions.length,
    guards: guards.length > 0 ? guards.slice(0, 32) : undefined,
    operations: operations.length > 0 ? operations.slice(0, 96) : undefined,
    stateTransitions: stateTransitions.length > 0 ? stateTransitions.slice(0, 32) : undefined,
    diagnostics: dedupStr([...(left.diagnostics ?? []), ...(right.diagnostics ?? [])]).slice(0, 16),
  };
}

function dedupeSemanticOperations(
  operations: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>,
): NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']> {
  const seen = new Set<string>();
  const out: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']> = [];
  for (const operation of operations) {
    const key = `${operation.id}:${operation.kind}:${operation.target ?? ''}:${operation.line ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(operation);
  }
  return out;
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
    structTypes: graph.structTypes ?? {},
    extractor: graph.extractor,
    fileExtractors: graph.fileExtractors,
    semanticStats: graph.semanticStats,
  };
}

export function graphFromJSON(json: unknown): RelationalGraph {
  const obj = json as {
    nodes?: RelationalNode[];
    edges?: RelationalEdge[];
    roleMap?: RelationalGraph['roleMap'];
    stateMachines?: RelationalGraph['stateMachines'];
    structTypes?: RelationalGraph['structTypes'];
    extractor?: RelationalGraph['extractor'];
    fileExtractors?: RelationalGraph['fileExtractors'];
    semanticStats?: RelationalGraph['semanticStats'];
  };
  const graph = emptyGraph(obj.extractor ?? 'merged');
  for (const node of obj.nodes ?? []) graph.nodes.set(node.id, node);
  graph.edges = obj.edges ?? [];
  graph.roleMap = obj.roleMap ?? [];
  graph.stateMachines = obj.stateMachines ?? [];
  graph.structTypes = obj.structTypes ?? {};
  graph.fileExtractors = obj.fileExtractors;
  graph.semanticStats = obj.semanticStats;
  return graph;
}
