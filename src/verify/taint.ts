import type { CallGraph, CallGraphEdge, FunctionScope, StateAccess } from '../context/deterministic.js';
import type { FalsificationAttempt, FindingV2 } from '../types/index.js';

export interface TaintTraceResult {
  attempt: FalsificationAttempt;
  summary: {
    entryMatched: boolean;
    sinkMatched: boolean;
    attackerControlClaimed: boolean;
    stateTouched: string[];
    reachableCallees: string[];
  };
}

function normalize(value: string | undefined): string {
  return (value ?? '').toLowerCase().replace(/[^a-z0-9_]+/g, ' ').trim();
}

function functionMatches(fn: FunctionScope, query: string): boolean {
  const normalizedQuery = normalize(query);
  if (!normalizedQuery) return false;
  return normalizedQuery.includes(normalize(fn.name)) ||
    normalize(fn.name).includes(normalizedQuery) ||
    normalizedQuery.includes(normalize(fn.containingType ?? ''));
}

function edgeMatches(edge: CallGraphEdge, query: string): boolean {
  const normalizedQuery = normalize(query);
  return normalize(edge.callee).includes(normalizedQuery) ||
    normalizedQuery.includes(normalize(edge.callee)) ||
    normalize(edge.caller.function).includes(normalizedQuery) ||
    normalizedQuery.includes(normalize(edge.caller.function));
}

function findEntryFunctions(finding: FindingV2, callGraph: CallGraph): FunctionScope[] {
  const pathEntry = finding.hunterExploitPath?.entryPoint;
  const queries = [finding.function, pathEntry, `${finding.file}:${finding.function ?? ''}`]
    .filter((query): query is string => Boolean(query));
  return callGraph.functions.filter((fn) =>
    fn.file === finding.file &&
    queries.some((query) => functionMatches(fn, query)),
  );
}

function findSinkEdges(finding: FindingV2, callGraph: CallGraph): CallGraphEdge[] {
  const sink = finding.hunterExploitPath?.sinkOperation;
  const sinkText = [
    sink ?? '',
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    finding.codeSnippet,
  ].join(' ');
  const normalizedSink = normalize(sinkText);
  const entryFunction = finding.function ? normalize(finding.function) : '';

  return callGraph.edges.filter((edge) => {
    if (sink && edgeMatches(edge, sink)) return true;
    const edgeCallee = normalize(edge.callee);
    const sameFunction = !entryFunction || normalize(edge.caller.function).includes(entryFunction) || entryFunction.includes(normalize(edge.caller.function));
    const externalCallClaimed = /(external|call|transfer|send|callback|reent|delegatecall|cross contract)/i.test(normalizedSink);
    const edgeIsExternal =
      edge.type === 'external' ||
      edge.type === 'cross_contract' ||
      /(call|transfer|send|delegatecall)/i.test(edgeCallee);
    return sameFunction && externalCallClaimed && edgeIsExternal;
  });
}

function collectReachableCallees(entries: FunctionScope[], callGraph: CallGraph, maxDepth = 4): Set<string> {
  const reachable = new Set<string>();
  let frontier = new Set(entries.map((entry) => entry.name));

  for (let depth = 0; depth < maxDepth && frontier.size > 0; depth++) {
    const next = new Set<string>();
    for (const edge of callGraph.edges) {
      if (!frontier.has(edge.caller.function)) continue;
      if (!reachable.has(edge.callee)) {
        reachable.add(edge.callee);
        next.add(edge.callee);
      }
    }
    frontier = next;
  }

  return reachable;
}

function collectStateTouches(entries: FunctionScope[], reachableCallees: Set<string>, callGraph: CallGraph): StateAccess[] {
  const functionNames = new Set([
    ...entries.map((entry) => entry.name),
    ...reachableCallees,
  ]);
  return callGraph.stateAccesses.filter((access) =>
    functionNames.has(access.function),
  );
}

export function analyzeTaintTrace(
  finding: FindingV2,
  callGraph: CallGraph | undefined,
): TaintTraceResult | null {
  if (!callGraph) return null;

  const entries = findEntryFunctions(finding, callGraph);
  const sinkEdges = findSinkEdges(finding, callGraph);
  const reachableCallees = collectReachableCallees(entries, callGraph);
  const stateTouches = collectStateTouches(entries, reachableCallees, callGraph);
  const attackerControlClaimed =
    finding.hunterExploitPath?.attackerControlAtSink === 'full' ||
    finding.hunterExploitPath?.attackerControlAtSink === 'partial' ||
    /attacker|caller|user|msg\.sender|signer|input|controlled/i.test([
      finding.description,
      finding.brokenAssumption ?? '',
      ...(finding.exploitScenario ?? []),
    ].join(' '));

  const entryMatched = entries.length > 0;
  const sinkMatched =
    sinkEdges.length > 0 ||
    (finding.hunterExploitPath?.sinkOperation
      ? reachableCallees.has(finding.hunterExploitPath.sinkOperation)
      : false);
  const stateNames = [...new Set(stateTouches.map((touch) => `${touch.state}:${touch.accessType}`))].slice(0, 12);
  const calleeNames = [...reachableCallees].slice(0, 16);

  const evidence = [
    `entry_matched=${entryMatched}`,
    `sink_matched=${sinkMatched}`,
    `attacker_control_claimed=${attackerControlClaimed}`,
    `reachable_callees=${calleeNames.join(', ') || 'none'}`,
    `state_touches=${stateNames.join(', ') || 'none'}`,
  ].join('; ');

  const result =
    entryMatched && sinkMatched && attackerControlClaimed
      ? 'path-hint'
      : 'inconclusive';

  return {
    attempt: {
      method: 'value_bound_analysis',
      description: 'Deterministic taint/value-flow path hint over extracted call graph',
      result,
      evidence,
    },
    summary: {
      entryMatched,
      sinkMatched,
      attackerControlClaimed,
      stateTouched: stateNames,
      reachableCallees: calleeNames,
    },
  };
}
