import type { RelationalGraph, RelationalQualitySummary } from '../../types/index.js';
import { buildCallResolutionIndex, resolveCallEdgeTargets } from './call-resolution.js';

export function summarizeRelationalGraphQuality(graph: RelationalGraph): RelationalQualitySummary {
  let functionNodes = 0;
  let contractNodes = 0;
  let variableNodes = 0;
  let modifierNodes = 0;
  let eventNodes = 0;
  let functionsWithStateAccess = 0;
  let functionsWithRequires = 0;
  let functionsWithTemporalOrdering = 0;
  let functionsWithMemberTypes = 0;

  for (const node of graph.nodes.values()) {
    if (node.kind === 'function') {
      functionNodes++;
      if ((node.reads?.length ?? 0) > 0 || (node.writes?.length ?? 0) > 0) functionsWithStateAccess++;
      if ((node.requires?.length ?? 0) > 0) functionsWithRequires++;
      if ((node.temporalOrdering?.length ?? 0) > 0) functionsWithTemporalOrdering++;
      if (node.memberTypes && Object.keys(node.memberTypes).length > 0) functionsWithMemberTypes++;
      continue;
    }
    if (node.kind === 'contract') contractNodes++;
    else if (node.kind === 'variable') variableNodes++;
    else if (node.kind === 'modifier') modifierNodes++;
    else if (node.kind === 'event') eventNodes++;
  }

  let callEdges = 0;
  let resolvedCallEdges = 0;
  let unresolvedCallEdges = 0;
  let resolvedQualifiedCallEdges = 0;
  let resolvedBareCallEdges = 0;
  let unresolvedQualifiedCallEdges = 0;
  let unresolvedBareCallEdges = 0;
  let externalCallEdges = 0;
  let lowLevelCallEdges = 0;
  let stateReadEdges = 0;
  let stateWriteEdges = 0;
  let passesMemoryEdges = 0;
  let reachEdges = 0;
  const resolutionIndex = buildCallResolutionIndex(graph);

  for (const edge of graph.edges) {
    if (edge.kind === 'calls') {
      callEdges++;
      const resolution = resolveCallEdgeTargets(edge, resolutionIndex);
      const resolved = resolution.targets.length > 0;
      if (resolved) {
        resolvedCallEdges++;
        if (resolution.mode.startsWith('qualified-')) resolvedQualifiedCallEdges++;
        else resolvedBareCallEdges++;
      } else {
        unresolvedCallEdges++;
        if (resolution.mode === 'unresolved-qualified') unresolvedQualifiedCallEdges++;
        else unresolvedBareCallEdges++;
      }
      if (edge.callType && edge.callType !== 'internal') externalCallEdges++;
      if (
        edge.callType === 'delegatecall' ||
        edge.callType === 'staticcall' ||
        edge.to.endsWith('.call')
      ) {
        lowLevelCallEdges++;
      }
      continue;
    }
    if (edge.kind === 'reads') stateReadEdges++;
    else if (edge.kind === 'writes') stateWriteEdges++;
    else if (edge.kind === 'passes-memory') passesMemoryEdges++;
    else if (edge.kind === 'reaches') reachEdges++;
  }

  return {
    functionNodes,
    contractNodes,
    variableNodes,
    modifierNodes,
    eventNodes,
    callEdges,
    resolvedCallEdges,
    unresolvedCallEdges,
    resolvedQualifiedCallEdges,
    resolvedBareCallEdges,
    unresolvedQualifiedCallEdges,
    unresolvedBareCallEdges,
    externalCallEdges,
    lowLevelCallEdges,
    stateReadEdges,
    stateWriteEdges,
    passesMemoryEdges,
    reachEdges,
    functionsWithStateAccess,
    functionsWithRequires,
    functionsWithTemporalOrdering,
    functionsWithMemberTypes,
  };
}
