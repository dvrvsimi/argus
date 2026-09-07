import { createHash } from 'node:crypto';

import type { HunterType } from './hunters.js';
import type { AuditContext, FileContent, RelationalGraph, RelationalNode } from '../types/index.js';
import {
  buildCallResolutionIndex,
  resolveCallEdgeTargets,
  type CallResolutionIndex,
} from '../context/relational/call-resolution.js';
import {
  analyzeArithmeticBoundaryFacts,
  type ArithmeticBoundaryFact,
} from '../static-analysis/arithmetic-boundaries.js';

export type DiscoveryTaskSource =
  | 'guard-asymmetry'
  | 'liability-omission'
  | 'value-movement-guard'
  | 'state-machine-transition'
  | 'signature-replay'
  | 'oracle-settlement'
  | 'callback-value-composite'
  | 'approval-drain'
  | 'arithmetic-boundary'
  | 'semantic-depth'
  | 'slot-graph';

export interface DiscoveryProofObligation {
  kind: string;
  question: string;
  evidence?: string;
}

export interface SourceSlice {
  file: string;
  reason: string;
  startLine: number;
  endLine: number;
  content: string;
}

export interface DiscoveryTask {
  id: string;
  source: DiscoveryTaskSource;
  hunter: HunterType;
  score: number;
  primaryFile: string;
  primaryFunction?: string;
  attackQuestion: string;
  killCondition: string;
  proofObligations: DiscoveryProofObligation[];
  relatedFiles: string[];
  sourceSlices: SourceSlice[];
  /** Structured deterministic facts that originated this task. */
  analysisFacts?: ArithmeticBoundaryFact[];
}

export interface BuildDiscoveryTasksOptions {
  maxTasks?: number;
  maxTasksPerFile?: number;
  maxSlicesPerTask?: number;
  /** Precomputed full fact set, retained separately by the coordinator. */
  analysisFacts?: readonly ArithmeticBoundaryFact[];
}

interface TaskSeed {
  id: string;
  source: DiscoveryTaskSource;
  hunter: HunterType;
  score: number;
  primaryFile: string;
  primaryFunction?: string;
  /** Exact relational identity when the seed originates from a graph node. */
  primaryNodeId?: string;
  line?: number;
  attackQuestion: string;
  killCondition: string;
  proofObligations: DiscoveryProofObligation[];
  relatedHints: string[];
  /** Exact identities for comparison/callee nodes; never reduced to bare names. */
  relatedNodeIds?: string[];
  analysisFacts?: ArithmeticBoundaryFact[];
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'task';
}

function optionalNonNegativeEnv(name: string): number | undefined {
  if (!(name in process.env)) return undefined;
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
}

function optionalPositiveEnv(name: string): number | undefined {
  if (!(name in process.env)) return undefined;
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
}

function lineWindow(file: FileContent, startLine: number, endLine: number, reason: string, radius = 8): SourceSlice {
  const lines = file.content.split('\n');
  const start = Math.max(1, startLine - radius);
  const end = Math.min(lines.length, endLine + radius);
  return {
    file: file.path,
    reason,
    startLine: start,
    endLine: end,
    content: lines.slice(start - 1, end).join('\n'),
  };
}

function fullSmallFileSlice(file: FileContent, reason: string): SourceSlice {
  const lines = file.content.split('\n');
  return {
    file: file.path,
    reason,
    startLine: 1,
    endLine: lines.length,
    content: file.content,
  };
}

function sourceRangeSlice(file: FileContent, node: RelationalNode, reason: string): SourceSlice | null {
  const range = node.sourceRange;
  if (!range || !Number.isInteger(range.startLine) || !Number.isInteger(range.endLine) ||
    range.startLine < 1 || range.endLine < range.startLine || range.endLine > file.content.split('\n').length) return null;
  return lineWindow(file, range.startLine, range.endLine, reason, 4);
}

function findFunctionSlice(file: FileContent, functionName: string | undefined, reason: string): SourceSlice | null {
  if (!functionName) return null;
  const bareName = functionName.replace(/\(.*$/, '');
  const lines = file.content.split('\n');
  const escapedName = bareName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const functionRe = bareName === 'constructor' || bareName === 'receive' || bareName === 'fallback'
    ? new RegExp(`\\b${escapedName}\\s*\\(`)
    : new RegExp(`\\bfunction\\s+${escapedName}\\s*\\(`);
  const matches = lines.flatMap((line, index) => functionRe.test(line) ? [index] : []);
  if (matches.length !== 1) return null;
  const index = matches[0]!;

  let braceDepth = 0;
  let sawOpen = false;
  let endIndex = Math.min(lines.length - 1, index + 80);
  for (let i = index; i < lines.length; i++) {
    for (const ch of lines[i]) {
      if (ch === '{') {
        braceDepth++;
        sawOpen = true;
      } else if (ch === '}') {
        braceDepth--;
      }
    }
    if (sawOpen && braceDepth <= 0) {
      endIndex = i;
      break;
    }
  }
  return lineWindow(file, index + 1, endIndex + 1, reason, 6);
}

function stateDeclarationSlices(file: FileContent, names: string[], max = 4): SourceSlice[] {
  const out: SourceSlice[] = [];
  const unique = [...new Set(names.filter(Boolean))].slice(0, max);
  if (unique.length === 0) return out;
  const lines = file.content.split('\n');
  for (const name of unique) {
    const re = new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
    const idx = lines.findIndex((line) =>
      re.test(line) &&
      !/function\s+/i.test(line) &&
      /(mapping|uint|int|address|bool|bytes|string|enum|struct|public|private|internal|constant|immutable)/i.test(line),
    );
    if (idx >= 0) out.push(lineWindow(file, idx + 1, idx + 1, `state declaration for ${name}`, 3));
  }
  return out;
}

function arithmeticBoundarySeeds(
  files: FileContent[],
  analysisFacts?: readonly ArithmeticBoundaryFact[],
): TaskSeed[] {
  return [...(analysisFacts ?? analyzeArithmeticBoundaryFacts(files))]
    .filter((fact) => fact.actionable && fact.guardStatus === 'unguarded')
    .map((fact): TaskSeed => {
      const operation = fact.operation === 'muldiv-denominator'
        ? 'a library mulDiv denominator'
        : fact.operation === 'division-assignment-denominator'
          ? 'a native /= denominator'
          : 'a native division denominator';
      return {
        id: `arithmetic-boundary-${fact.id}`,
        source: 'arithmetic-boundary',
        hunter: 'precision-boundaries',
        score: fact.confidence,
        primaryFile: fact.file,
        primaryFunction: fact.function,
        line: fact.line,
        attackQuestion:
          `${fact.function} uses ${fact.denominator} as ${operation} after deriving it from max/preview capacity without a bounded dominating zero guard. ` +
          `Can zero liquidity/capacity make a view/preview/max path revert or miscompute instead of satisfying boundary semantics?`,
        killCondition:
          `${fact.denominator} is dominated by a zero guard, is statically/non-locally guaranteed non-zero, or no external/read-only max/preview path can reach this arithmetic edge.`,
        proofObligations: [
          { kind: 'denominator-zero-boundary', question: `Can ${fact.denominator} be zero under empty, exhausted, paused, capped, or unavailable liquidity/capacity state?`, evidence: fact.id },
          { kind: 'guard-dominance', question: `Does any guard before the arithmetic operation force ${fact.denominator} > 0 on every path?`, evidence: `${fact.guardAnalysisTier}:${fact.guardStatus}` },
          { kind: 'path-feasibility', question: 'Can an external/read-only max/preview/convert path reach this arithmetic edge?', evidence: fact.reachability.entrypoints.join(', ') || fact.function },
          { kind: 'spec-boundary', question: 'If this is a preview/max/view path, should the function return a bounded value rather than revert at the zero-capacity boundary?' },
          { kind: 'impact', question: 'Does the revert/miscompute affect integrations, withdrawals, redemptions, accounting, health checks, or downstream transaction routing?' },
        ],
        relatedHints: fact.reachability.entrypoints.map((entrypoint) => `${fact.file}:${entrypoint}`),
        analysisFacts: [fact],
      };
    })
    .sort((left, right) => right.score - left.score || left.id.localeCompare(right.id))
    .slice(0, 24);
}

function nodesForFunction(graph: RelationalGraph | undefined, seed: TaskSeed): RelationalNode[] {
  if (!graph || (!seed.primaryFunction && !seed.primaryNodeId)) return [];
  const nodes = [...graph.nodes.values()].filter((node) => node.kind === 'function' && node.file === seed.primaryFile);
  if (seed.primaryNodeId) return nodes.filter((node) => node.id === seed.primaryNodeId);
  const identity = seed.primaryFunction!;
  const exact = nodes.filter((node) => node.id === identity || node.signature === identity || node.id.endsWith(`::${identity}`));
  // An explicit signature that is absent never authorizes a different overload.
  const matches = exact.length > 0 ? exact : identity.includes('(') ? [] : nodes.filter((node) => node.name === identity);
  if (matches.length <= 1) return matches;
  if (seed.line !== undefined) {
    const byRange = matches.filter((node) => node.sourceRange &&
      node.sourceRange.startLine <= seed.line! && node.sourceRange.endLine >= seed.line!);
    if (byRange.length === 1) return byRange;
    const byLine = matches.filter((node) => node.line === seed.line);
    if (byLine.length === 1) return byLine;
  }
  // Keep ambiguity visible as a line/file fallback, not a first-node decision
  // that would also pull a different overload's slots and neighbors.
  return [];
}

function neighborNodeIds(graph: RelationalGraph | undefined, nodeIds: Set<string>, max = 8): string[] {
  if (!graph || nodeIds.size === 0) return [];
  const out: string[] = [];
  const add = (id: string): void => {
    if (nodeIds.has(id) || out.includes(id)) return;
    if (!graph.nodes.has(id)) return;
    out.push(id);
  };
  for (const edge of graph.edges) {
    if (out.length >= max) break;
    if ((edge.kind === 'calls' || edge.kind === 'reaches') && nodeIds.has(edge.from)) add(edge.to);
    if ((edge.kind === 'calls' || edge.kind === 'reaches') && nodeIds.has(edge.to)) add(edge.from);
  }

  const touchedSlots = new Set<string>();
  for (const edge of graph.edges) {
    if ((edge.kind === 'reads' || edge.kind === 'writes') && nodeIds.has(edge.from)) {
      touchedSlots.add(edge.to);
    }
  }
  for (const edge of graph.edges) {
    if (out.length >= max) break;
    if ((edge.kind === 'reads' || edge.kind === 'writes') && touchedSlots.has(edge.to)) add(edge.from);
  }
  return out.slice(0, max);
}

function nodeLineSlice(file: FileContent, node: RelationalNode, reason: string): SourceSlice | null {
  if (!node.line || !Number.isInteger(node.line) || node.line < 1 || node.line > file.content.split('\n').length) return null;
  return lineWindow(file, node.line, node.line, reason);
}

function slicesForSeed(seed: TaskSeed, files: FileContent[], graph: RelationalGraph | undefined, maxSlices: number): SourceSlice[] {
  const byPath = new Map(files.map((file) => [file.path, file]));
  const primary = byPath.get(seed.primaryFile);
  const slices: SourceSlice[] = [];
  const primaryNodes = nodesForFunction(graph, seed);

  if (primary) {
    const rangeSlice = primaryNodes
      .map((node) => sourceRangeSlice(primary, node, 'primary suspicious function range'))
      .find((slice): slice is SourceSlice => Boolean(slice));
    const identifiedLine = primaryNodes[0]?.line;
    const functionSlice = rangeSlice ?? (seed.line
      ? lineWindow(primary, seed.line, seed.line, 'primary suspicious line')
      : identifiedLine ? nodeLineSlice(primary, primaryNodes[0]!, 'primary suspicious function from relational graph line')
      : !seed.primaryNodeId && !seed.primaryFunction?.includes('(')
        ? findFunctionSlice(primary, seed.primaryFunction, 'primary suspicious function') : null);
    if (functionSlice) {
      slices.push(functionSlice);
    } else if (seed.line) {
      slices.push(lineWindow(primary, seed.line, seed.line, 'primary suspicious line'));
    } else {
      const primaryNodeLine = primaryNodes
        .map((node) => nodeLineSlice(primary, node, 'primary suspicious function from relational graph line'))
        .find((slice): slice is SourceSlice => Boolean(slice));
      if (primaryNodeLine) slices.push(primaryNodeLine);
      else if (primary.chars <= 24_000) slices.push(fullSmallFileSlice(primary, 'primary file'));
    }
  }

  const primaryIds = new Set(primaryNodes.map((node) => node.id));
  const relatedIds = new Set(seed.relatedNodeIds ?? []);
  // Explicit comparison evidence takes precedence over incidental graph context.
  // An unavailable exact node/range cannot authorize a different overload.
  for (const nodeId of relatedIds) {
    if (slices.length >= maxSlices) break;
    if (primaryIds.has(nodeId)) continue;
    const node = graph?.nodes.get(nodeId);
    if (!node || node.kind !== 'function') continue;
    const file = byPath.get(node.file);
    if (!file) continue;
    const slice = sourceRangeSlice(file, node, `task-related function range: ${node.id}`) ??
      nodeLineSlice(file, node, `task-related function line: ${node.id}`);
    if (slice) slices.push(slice);
  }
  const slotNames = primaryNodes.flatMap((node) => [...(node.reads ?? []), ...(node.writes ?? [])]);
  if (primary && slices.length < maxSlices) {
    slices.push(...stateDeclarationSlices(primary, slotNames, Math.min(4, maxSlices - slices.length)));
  }

  const neighborIds = neighborNodeIds(graph, primaryIds, Math.max(0, maxSlices - slices.length));
  for (const nodeId of neighborIds) {
    if (slices.length >= maxSlices) break;
    if (relatedIds.has(nodeId)) continue;
    const node = graph?.nodes.get(nodeId);
    if (!node || node.kind !== 'function') continue;
    const file = byPath.get(node.file);
    if (!file) continue;
    const slice =
      sourceRangeSlice(file, node, `related ${node.file === seed.primaryFile ? 'same-file' : 'cross-file'} function range: ${node.name}`) ??
      nodeLineSlice(file, node, `related ${node.file === seed.primaryFile ? 'same-file' : 'cross-file'} function line: ${node.name}`);
    if (slice) slices.push(slice);
  }

  for (const hint of seed.relatedHints) {
    if (slices.length >= maxSlices) break;
    const separator = hint.lastIndexOf(':');
    if (separator <= 0 || separator >= hint.length - 1) continue;
    const hintFile = hint.slice(0, separator);
    const hintFunction = hint.slice(separator + 1);
    const file = byPath.get(hintFile);
    if (!file) continue;
    const slice = findFunctionSlice(file, hintFunction, `task-related hint: ${hint}`);
    if (slice) slices.push(slice);
  }

  return dedupeSlices(slices).slice(0, maxSlices);
}

function dedupeSlices(slices: SourceSlice[]): SourceSlice[] {
  const seen = new Set<string>();
  const out: SourceSlice[] = [];
  for (const slice of slices) {
    const key = `${slice.file}:${slice.startLine}:${slice.endLine}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(slice);
  }
  return out;
}

function inlineGuardEvidence(
  guards: Array<{ line: number; kind: string; condition: string; matchedMissingGuards?: string[] }> | undefined,
): string {
  if (!guards || guards.length === 0) return '';
  return guards
    .slice(0, 4)
    .map((guard) => `${guard.kind}@${guard.line}: ${guard.condition}${guard.matchedMissingGuards?.length ? ` matches [${guard.matchedMissingGuards.join(', ')}]` : ''}`)
    .join(' | ');
}

function evidenceObligations(
  missing: string[] | undefined,
  safe: string[] | undefined,
  intended: string[] | undefined,
): DiscoveryProofObligation[] {
  const out: DiscoveryProofObligation[] = [];
  for (const item of (missing ?? []).slice(0, 4)) {
    if (item) out.push({ kind: 'missing-evidence', question: `Resolve missing evidence before escalating: ${item}` });
  }
  for (const item of (safe ?? []).slice(0, 4)) {
    if (item) out.push({ kind: 'safe-evidence', question: `Try to kill this lead using safe evidence: ${item}` });
  }
  for (const item of (intended ?? []).slice(0, 3)) {
    if (item) out.push({ kind: 'intended-design', question: `Check intended-design explanation: ${item}` });
  }
  return out;
}

function semanticText(node: RelationalNode): string {
  const summary = node.semanticSummary;
  return [
    node.id,
    node.name,
    node.signature ?? '',
    ...(node.reads ?? []),
    ...(node.writes ?? []),
    ...(node.calls ?? []),
    ...(node.requires ?? []),
    ...(summary?.operations ?? []).map((operation) => [
      operation.kind,
      operation.target ?? '',
      operation.method ?? '',
      operation.valueExpression ?? '',
      operation.taintSources?.join(',') ?? '',
    ].join(':')),
    ...(summary?.stateTransitions ?? []).map((transition) => `${transition.variable}->${transition.to ?? '?'}`),
  ].join(' ');
}

function semanticAttackerReachable(node: RelationalNode): boolean {
  return node.visibility === 'public' || node.visibility === 'external' || node.visibility === 'unknown' || !node.visibility;
}

function semanticReadOnly(node: RelationalNode): boolean {
  const mutability = (node.mutability ?? '').toLowerCase();
  return mutability.includes('view') || mutability.includes('pure');
}

function semanticOperationDominatedByGuard(node: RelationalNode, operationId: string): boolean {
  return (node.semanticSummary?.guards ?? []).some((guard) => guard.dominatesOperationIds?.includes(operationId));
}

function semanticHasGuard(node: RelationalNode): boolean {
  return (
    (node.modifiers ?? []).length > 0 ||
    (node.requires ?? []).length > 0 ||
    (node.semanticSummary?.guards ?? []).length > 0
  );
}

function normalizeSemanticGuardToken(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim().slice(0, 140);
}

function semanticGuardTokens(node: RelationalNode): string[] {
  const tokens = [
    ...(node.modifiers ?? []).map((modifier) => `mod:${normalizeSemanticGuardToken(modifier)}`),
    ...(node.roles ?? []).map((role) => `role:${normalizeSemanticGuardToken(role)}`),
    ...(node.requires ?? []).map((condition) => `require:${normalizeSemanticGuardToken(condition)}`),
    ...(node.semanticSummary?.guards ?? []).map((guard) => `${guard.kind}:${normalizeSemanticGuardToken(guard.condition)}`),
  ].filter((token) => token.length > 0);
  return [...new Set(tokens)].sort();
}

function semanticGuardSummary(tokens: string[]): string {
  if (tokens.length === 0) return 'no recorded guards/preconditions';
  return tokens.slice(0, 5).join(', ');
}

function strictTokenSubset(left: string[], right: string[]): boolean {
  if (left.length >= right.length) return false;
  const rightSet = new Set(right);
  return left.every((token) => rightSet.has(token));
}

function semanticSourceLine(node: RelationalNode): number | undefined {
  return node.semanticSummary?.operations?.find((operation) => operation.line)?.line ?? node.line;
}

function resolveSemanticCallees(
  graph: RelationalGraph,
  root: RelationalNode,
  index: CallResolutionIndex,
  maxDepth = 2,
  maxNodes = 8,
): RelationalNode[] {
  const out: RelationalNode[] = [];
  const visited = new Set<string>([root.id]);
  let frontier = new Set<string>([root.id]);
  for (let depth = 0; depth < maxDepth && frontier.size > 0; depth++) {
    const next = new Set<string>();
    for (const sourceId of frontier) {
      for (const edge of graph.edges) {
        if (edge.kind !== 'calls' || edge.from !== sourceId) continue;
        const resolved = resolveCallEdgeTargets(edge, index).targets;
        for (const targetId of resolved) {
          if (visited.has(targetId)) continue;
          const target = graph.nodes.get(targetId);
          if (!target || target.kind !== 'function') continue;
          visited.add(targetId);
          next.add(targetId);
          out.push(target);
          if (out.length >= maxNodes) return out;
        }
      }
    }
    frontier = next;
  }
  return out;
}

function semanticOperationsWithImpact(node: RelationalNode): NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']> {
  return (node.semanticSummary?.operations ?? []).filter((operation) =>
    Boolean(operation.movement) ||
    operation.kind === 'transition' ||
    operation.callType === 'delegatecall' ||
    operation.irType === 'LowLevelCall' ||
    /(nonce|used|filled|cancel|settle|resolve|payout|claim|withdraw|redeem|mint|burn|transfer|approval|allowance|owner|admin|role)/i.test(
      [operation.target, operation.method, operation.expression, operation.writes?.join(' ')].filter(Boolean).join(' '),
    ),
  );
}

function semanticInterproceduralFacts(
  graph: RelationalGraph,
  root: RelationalNode,
  index: CallResolutionIndex,
): {
  callees: RelationalNode[];
  operations: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>;
  hasInternalVerifier: boolean;
  hasNonceConsumption: boolean;
  hasValueMovement: boolean;
  hasStateTransition: boolean;
} {
  const callees = resolveSemanticCallees(graph, root, index);
  const operations = callees.flatMap(semanticOperationsWithImpact).slice(0, 32);
  const joined = [
    ...callees.map((callee) => semanticText(callee)),
    ...operations.map((operation) => [
      operation.kind,
      operation.target ?? '',
      operation.method ?? '',
      operation.expression ?? '',
      operation.writes?.join(' ') ?? '',
    ].join(':')),
  ].join(' ');
  return {
    callees,
    operations,
    hasInternalVerifier: /(verify|signature|signer|digest|ecrecover|isvalidsignature|authorization|permit|witness)/i.test(joined),
    hasNonceConsumption: /(nonce|used|filled|cancel|executed|salt|deadline|expiry|expiration)/i.test(joined),
    hasValueMovement: operations.some((operation) => operation.movement) || /(transfer|transferfrom|mint|burn|withdraw|redeem|claim|payout|fee|collateral|asset|share)/i.test(joined),
    hasStateTransition: operations.some((operation) => operation.kind === 'transition') || /(state|status|phase|settled|resolved|finalized|paused|locked|claimed)/i.test(joined),
  };
}

function semanticCalleeImpact(node: RelationalNode): {
  operations: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>;
  labels: string[];
  hasInternalVerifier: boolean;
  hasNonceConsumption: boolean;
  hasValueMovement: boolean;
  hasStateTransition: boolean;
} {
  const operations = semanticOperationsWithImpact(node);
  const text = [
    semanticText(node),
    ...operations.map((operation) => [
      operation.kind,
      operation.target ?? '',
      operation.method ?? '',
      operation.expression ?? '',
      operation.writes?.join(' ') ?? '',
    ].join(':')),
  ].join(' ');
  const hasInternalVerifier = /(verify|signature|signer|digest|ecrecover|isvalidsignature|authorization|permit|witness)/i.test(text);
  const hasNonceConsumption = /(nonce|used|filled|cancel|executed|salt|deadline|expiry|expiration)/i.test(text);
  const hasValueMovement = operations.some((operation) => operation.movement) || /(transfer|transferfrom|mint|burn|withdraw|redeem|claim|payout|fee|collateral|asset|share)/i.test(text);
  const hasStateTransition = operations.some((operation) => operation.kind === 'transition') || (node.semanticSummary?.stateTransitions ?? []).length > 0 || /(state|status|phase|settled|resolved|finalized|paused|locked|claimed)/i.test(text);
  const hasStateEffect = (node.writes ?? []).length > 0 || operations.some((operation) => operation.kind === 'write' || (operation.writes ?? []).length > 0);
  const labels = [
    hasInternalVerifier ? 'verifier/signature logic' : '',
    hasNonceConsumption ? 'nonce/order consumption' : '',
    hasValueMovement ? 'value movement' : '',
    hasStateTransition ? 'state transition' : '',
    hasStateEffect ? 'state effect' : '',
  ].filter(Boolean);
  return {
    operations,
    labels,
    hasInternalVerifier,
    hasNonceConsumption,
    hasValueMovement,
    hasStateTransition,
  };
}

function semanticReusableInternalCallee(node: RelationalNode): boolean {
  if (node.kind !== 'function') return false;
  const internalLike = node.visibility === 'internal' || node.visibility === 'private' || node.name.startsWith('_');
  if (!internalLike || !node.semanticSummary) return false;
  return semanticCalleeImpact(node).labels.length > 0;
}

interface SemanticEntrypointReach {
  root: RelationalNode;
  target: RelationalNode;
  depth: number;
  guards: string[];
}

function semanticEntrypointCalleeReaches(
  graph: RelationalGraph,
  index: CallResolutionIndex,
  maxDepth = 2,
  maxRoots = 80,
): Map<string, SemanticEntrypointReach[]> {
  const byTarget = new Map<string, SemanticEntrypointReach[]>();
  const roots = [...graph.nodes.values()]
    .filter((node) => node.kind === 'function' && semanticAttackerReachable(node) && !semanticReadOnly(node))
    .sort((a, b) => a.id.localeCompare(b.id))
    .slice(0, maxRoots);

  for (const root of roots) {
    const visited = new Set<string>([root.id]);
    let frontier = new Set<string>([root.id]);
    for (let depth = 1; depth <= maxDepth && frontier.size > 0; depth++) {
      const next = new Set<string>();
      for (const sourceId of frontier) {
        for (const edge of graph.edges) {
          if (edge.kind !== 'calls' || edge.from !== sourceId) continue;
          for (const targetId of resolveCallEdgeTargets(edge, index).targets) {
            if (visited.has(targetId)) continue;
            const target = graph.nodes.get(targetId);
            if (!target || target.kind !== 'function') continue;
            visited.add(targetId);
            next.add(targetId);
            if (semanticReusableInternalCallee(target)) {
              const reaches = byTarget.get(targetId) ?? [];
              reaches.push({ root, target, depth, guards: semanticGuardTokens(root) });
              byTarget.set(targetId, reaches);
            }
          }
        }
      }
      frontier = next;
    }
  }

  return byTarget;
}

function semanticCrossEntrypointReuseSeeds(
  graph: RelationalGraph,
  index: CallResolutionIndex,
): TaskSeed[] {
  const seeds: TaskSeed[] = [];
  for (const [targetId, reaches] of semanticEntrypointCalleeReaches(graph, index)) {
    const uniqueByRoot = new Map<string, SemanticEntrypointReach>();
    for (const reach of reaches) {
      const existing = uniqueByRoot.get(reach.root.id);
      if (!existing || reach.depth < existing.depth) uniqueByRoot.set(reach.root.id, reach);
    }
    const unique = [...uniqueByRoot.values()];
    if (unique.length < 2) continue;

    let selected: { weak: SemanticEntrypointReach; strong: SemanticEntrypointReach; strictSubset: boolean } | undefined;
    for (const weak of unique) {
      for (const strong of unique) {
        if (weak.root.id === strong.root.id) continue;
        if (strictTokenSubset(weak.guards, strong.guards)) {
          selected = { weak, strong, strictSubset: true };
          break;
        }
      }
      if (selected) break;
    }

    if (!selected) {
      const byGuardCount = new Set(unique.map((reach) => reach.guards.join('|'))).size > 1
        ? [...unique].sort((a, b) => a.guards.length - b.guards.length || a.root.id.localeCompare(b.root.id))
        : [];
      const weak = byGuardCount[0];
      const strong = [...byGuardCount].reverse().find((candidate) => candidate.root.id !== weak?.root.id && candidate.guards.length > (weak?.guards.length ?? 0));
      if (weak && strong) selected = { weak, strong, strictSubset: false };
    }

    if (!selected) continue;
    const callee = graph.nodes.get(targetId);
    if (!callee || callee.kind !== 'function') continue;
    const impact = semanticCalleeImpact(callee);
    const score = clamp01(
      0.56 +
      (selected.strictSubset ? 0.08 : 0.03) +
      (selected.weak.guards.length === 0 ? 0.03 : 0) +
      (impact.hasValueMovement ? 0.1 : 0) +
      (impact.hasInternalVerifier ? 0.08 : 0) +
      (impact.hasNonceConsumption ? 0.07 : 0) +
      (impact.hasStateTransition ? 0.05 : 0),
    );
    if (score < 0.58) continue;

    const movement = impact.operations.find((operation) => operation.movement)?.movement;
    const hunter: HunterType = impact.hasValueMovement
      ? hunterForSemanticMovement(movement?.kind, callee)
      : impact.hasInternalVerifier || impact.hasNonceConsumption
        ? 'access-control'
        : 'chain-hunter';
    const siblingRoots = unique
      .filter((reach) => reach.root.id !== selected.weak.root.id)
      .sort((a, b) => b.guards.length - a.guards.length || a.root.id.localeCompare(b.root.id))
      .slice(0, 3);
    const relatedNodeIds = [
      callee.id,
      ...siblingRoots.map((reach) => reach.root.id),
    ];
    const impactEvidence = [
      ...impact.labels,
      ...impact.operations.map((operation) => operation.movement?.sink ?? operation.target ?? operation.writes?.join(',')).filter(Boolean).slice(0, 4),
    ].join(', ');

    seeds.push({
      id: `semantic-reuse-${slugify(`${callee.file}-${callee.name}-${selected.weak.root.name}`)}`,
      source: 'semantic-depth',
      hunter,
      score,
      primaryFile: selected.weak.root.file,
      primaryFunction: selected.weak.root.signature ?? selected.weak.root.name,
      primaryNodeId: selected.weak.root.id,
      line: semanticSourceLine(selected.weak.root),
      attackQuestion:
        `${selected.weak.root.name} and ${selected.strong.root.name} both reach internal semantic callee ${callee.name} ` +
        `(${impact.labels.join(', ') || 'effect-like logic'}) through bounded call resolution, but ${selected.weak.root.name} has ` +
        `${selected.strictSubset ? 'a strict subset of' : 'fewer recorded'} guards/preconditions ` +
        `(${semanticGuardSummary(selected.weak.guards)}) versus ${selected.strong.root.name} (${semanticGuardSummary(selected.strong.guards)}). ` +
        `Can the weaker public path reuse ${callee.name}'s verifier/effect/value-movement assumptions without equivalent caller-side checks?`,
      killCondition:
        'All public entrypoints reaching the shared callee enforce equivalent signer/domain/nonce/phase/value preconditions, or the callee independently validates caller-specific assumptions before any verifier/effect/value movement.',
      proofObligations: [
        { kind: 'path-feasibility', question: `Can an unprivileged actor reach ${callee.name} through ${selected.weak.root.name} along the resolved call path?`, evidence: `${selected.weak.root.id} -> ${callee.id} depth=${selected.weak.depth}` },
        { kind: 'shared-callee', question: 'Confirm both public/external entrypoints resolve to the same internal semantic callee/effect function.', evidence: `${selected.strong.root.id} -> ${callee.id} depth=${selected.strong.depth}` },
        { kind: 'guard-dominance', question: 'Do weaker-path guards, callee-local guards, or upstream modifiers enforce the stronger entrypoint preconditions before the callee effects?' },
        { kind: 'cross-entrypoint-reuse', question: 'Can inputs authorized or constrained for the stronger path be replayed, reinterpreted, or reused through the weaker public path?' },
        { kind: impact.hasNonceConsumption || impact.hasInternalVerifier ? 'single-use-state' : 'value-movement', question: 'Tie the shared callee to verifier, nonce/order, value movement, state transition, or durable accounting effects.', evidence: impactEvidence },
      ],
      relatedHints: [],
      relatedNodeIds,
    });
  }

  return seeds.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, 16);
}

function hunterForSemanticMovement(kind: string | undefined, node: RelationalNode): HunterType {
  if (kind === 'transferFrom' || /approval|allowance|permit/i.test(semanticText(node))) return 'token-behavior';
  if (/oracle|price|settle|resolve|payout/i.test(semanticText(node))) return 'flash-loan';
  if (/callback|hook|receive|safeTransfer|onERC|call|delegatecall/i.test(semanticText(node))) return 'reentrancy';
  return 'access-control';
}

function semanticDepthSeeds(graph: RelationalGraph | undefined): TaskSeed[] {
  if (!graph?.semanticStats || graph.semanticStats.functions === 0) return [];
  const seeds: TaskSeed[] = [];
  const callResolutionIndex = buildCallResolutionIndex(graph);
  const seen = new Set<string>();
  const add = (seed: TaskSeed): void => {
    const key = `${seed.source}:${seed.primaryFile}:${seed.primaryFunction ?? ''}:${seed.attackQuestion}`;
    if (seen.has(key)) return;
    seen.add(key);
    seeds.push(seed);
  };

  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function') continue;
    if (!semanticAttackerReachable(node) || semanticReadOnly(node)) continue;
    const summary = node.semanticSummary;
    if (!summary) continue;
    const text = semanticText(node);

    for (const operation of summary.operations ?? []) {
      if (operation.kind !== 'call') continue;
      const movement = operation.movement;
      const tainted = (operation.taintSources ?? []).length > 0;
      const lowLevel = operation.callType === 'delegatecall' || operation.callType === 'external' || operation.irType === 'LowLevelCall';
      const guardDominates = semanticOperationDominatedByGuard(node, operation.id);
      if (!movement && !(tainted && lowLevel)) continue;
      if (guardDominates && !tainted) continue;
      const movementKind = movement?.kind;
      const score = clamp01(
        0.52 +
        (movement ? 0.12 : 0) +
        (tainted ? 0.16 : 0) +
        (lowLevel ? 0.08 : 0) +
        (!semanticHasGuard(node) ? 0.08 : 0) -
        (guardDominates ? 0.08 : 0),
      );
      if (score < 0.58) continue;
      add({
        id: `semantic-call-${slugify(`${node.file}-${node.name}-${operation.target ?? operation.id}`)}`,
        source: 'semantic-depth',
        hunter: hunterForSemanticMovement(movementKind, node),
        score,
        primaryFile: node.file,
        primaryFunction: node.signature ?? node.name,
        primaryNodeId: node.id,
        line: operation.line ?? semanticSourceLine(node),
        attackQuestion:
          movement
            ? `${node.name} reaches SlithIR value movement ${movement.kind}:${movement.sink}${tainted ? ` with tainted source(s) ${operation.taintSources?.join(', ')}` : ''}. Can an unprivileged actor move third-party/protocol value or bypass intended guard semantics?`
            : `${node.name} reaches SlithIR external dispatch ${operation.target ?? operation.method ?? operation.id} with tainted source(s) ${operation.taintSources?.join(', ')}. Can this become attacker-controlled call/selector/value movement?`,
        killCondition:
          'A dominating allowlist/role/self-only/asset-bound guard constrains the operation, or the operation cannot affect value, authority, accounting, settlement, approvals, or durable protocol state.',
        proofObligations: [
          { kind: 'path-feasibility', question: 'Can an unprivileged actor reach this SlithIR operation with useful inputs?', evidence: operation.taintSources?.join(', ') },
          { kind: 'guard-dominance', question: 'Does a modifier, require, allowlist, self-only check, or phase guard dominate the exact operation?', evidence: guardDominates ? 'Slither guard dominance exists; verify semantic equivalence.' : 'No Slither guard dominance recorded for this operation.' },
          { kind: 'value-movement', question: 'Tie the operation to concrete asset movement, approval spending, settlement payout, authority movement, or durable accounting impact.', evidence: movement?.sink ?? operation.target },
          { kind: 'actor-control', question: 'Is target, selector, receiver, amount, asset, or state write attacker-controlled or protocol-controlled?' },
        ],
        relatedHints: [],
      });
    }

    for (const transition of summary.stateTransitions ?? []) {
      const transitionText = `${transition.variable} ${transition.to ?? ''} ${text}`;
      const securityRelevant =
        /(state|status|phase|stage|mode|resolved|finalized|settled|paused|locked|closed|initialized|active|flag|dispute|challenge|claimed)/i.test(transition.variable) ||
        /(settle|resolve|redeem|payout|withdraw|claim|mint|burn|fee|collateral|asset|share|oracle|dispute)/i.test(transitionText);
      if (!securityRelevant) continue;
      const guarded = (transition.guardOperationIds ?? []).length > 0;
      const hasMovement = (summary.operations ?? []).some((operation) => operation.movement);
      const score = clamp01(0.5 + (!guarded ? 0.13 : 0) + (hasMovement ? 0.12 : 0) + (!semanticHasGuard(node) ? 0.07 : 0));
      if (score < 0.58) continue;
      add({
        id: `semantic-transition-${slugify(`${node.file}-${node.name}-${transition.variable}`)}`,
        source: 'semantic-depth',
        hunter: 'chain-hunter',
        score,
        primaryFile: node.file,
        primaryFunction: node.signature ?? node.name,
        primaryNodeId: node.id,
        line: transition.line ?? semanticSourceLine(node),
        attackQuestion: `${node.name} writes semantic state transition ${transition.variable}${transition.to ? ` -> ${transition.to}` : ''}. Can this skip phases, mutate terminal state, or unlock value movement out of order?`,
        killCondition:
          'The transition is monotonic, self-only, terminal-safe, role/phase dominated, or cannot influence settlement, redemption, withdrawal, authority, or durable protocol state.',
        proofObligations: [
          { kind: 'state-transition', question: 'Identify allowed from/to states and whether this write can skip or repeat a forbidden transition.', evidence: `${transition.variable}${transition.to ? ` -> ${transition.to}` : ''}` },
          { kind: 'guard-dominance', question: 'Does a phase/role/finality guard dominate the transition write?', evidence: guarded ? `Guard ids: ${transition.guardOperationIds?.join(', ')}` : 'No dominating Slither guard recorded for transition.' },
          { kind: 'path-feasibility', question: 'Can an unprivileged actor reach this transition with useful inputs?' },
          { kind: 'value-movement', question: 'Tie the transition to payout, redemption, withdrawal, mint/burn, fee, oracle settlement, or authority impact.' },
        ],
        relatedHints: [],
      });
    }

    const interprocedural = semanticInterproceduralFacts(graph, node, callResolutionIndex);
    if (interprocedural.callees.length > 0 && interprocedural.operations.length > 0) {
      const hasRootSignatureSignal = /(signature|signer|digest|permit|authorization|witness|order)/i.test(text);
      const hasRootValueSignal = /(fill|match|execute|settle|resolve|withdraw|redeem|claim|transfer|mint|burn|fee|collateral|asset|share)/i.test(text);
      const interesting =
        (hasRootSignatureSignal && (interprocedural.hasNonceConsumption || interprocedural.hasValueMovement)) ||
        (hasRootValueSignal && (interprocedural.hasValueMovement || interprocedural.hasStateTransition)) ||
        (interprocedural.hasInternalVerifier && interprocedural.hasValueMovement);
      if (interesting) {
        const score = clamp01(
          0.54 +
          (interprocedural.hasValueMovement ? 0.12 : 0) +
          (interprocedural.hasNonceConsumption ? 0.1 : 0) +
          (interprocedural.hasInternalVerifier ? 0.08 : 0) +
          (interprocedural.hasStateTransition ? 0.06 : 0),
        );
        if (score >= 0.58) {
          const relatedHints = interprocedural.callees
            .slice(0, 4)
            .map((callee) => `${callee.file}:${callee.signature ?? callee.name}`);
          add({
            id: `semantic-chain-${slugify(`${node.file}-${node.name}-${interprocedural.callees.map((callee) => callee.name).join('-')}`)}`,
            source: 'semantic-depth',
            hunter: hasRootSignatureSignal || interprocedural.hasInternalVerifier ? 'access-control' : hunterForSemanticMovement(undefined, node),
            score,
            primaryFile: node.file,
            primaryFunction: node.signature ?? node.name,
            primaryNodeId: node.id,
            line: semanticSourceLine(node),
            attackQuestion:
              `${node.name} composes into semantic callee(s) ${interprocedural.callees.map((callee) => callee.name).join(', ')} ` +
              `with ${interprocedural.hasInternalVerifier ? 'internal verifier/signature logic, ' : ''}` +
              `${interprocedural.hasNonceConsumption ? 'nonce/order consumption, ' : ''}` +
              `${interprocedural.hasValueMovement ? 'value movement, ' : ''}` +
              `${interprocedural.hasStateTransition ? 'state transition, ' : ''}` +
              `across a bounded call chain. Can caller/callee guard, nonce, phase, or value semantics diverge?`,
            killCondition:
              'The caller and all semantic callees enforce equivalent signer/domain/nonce/phase/value guards, effects occur before external value movement, and no alternate public path reaches the callee with weaker assumptions.',
            proofObligations: [
              { kind: 'path-feasibility', question: 'Can an unprivileged actor execute the caller and reach the listed semantic callee chain?', evidence: relatedHints.join(' | ') },
              { kind: 'guard-dominance', question: 'Do caller guards and callee guards compose, or is the callee reachable from another public path with weaker guards?' },
              { kind: 'single-use-state', question: 'If signatures/orders/nonces are involved, is single-use state consumed before all value effects and shared across all entry paths?', evidence: interprocedural.hasNonceConsumption ? 'nonce/order-like callee operation observed' : undefined },
              { kind: 'value-movement', question: 'Tie callee effects to transfer, mint/burn, claim, payout, fee, collateral, approval, authority, or durable accounting impact.', evidence: interprocedural.operations.map((operation) => operation.movement?.sink ?? operation.target).filter(Boolean).slice(0, 5).join(', ') },
              { kind: 'cross-path-reuse', question: 'Can another public function call the same verifier/effect callee with different preconditions?' },
            ],
            relatedHints: [],
            relatedNodeIds: interprocedural.callees.slice(0, 4).map((callee) => callee.id),
          });
        }
      }
    }
  }

  seeds.push(...semanticCrossEntrypointReuseSeeds(graph, callResolutionIndex));

  return seeds.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, 32);
}

function seedsFromContext(context: AuditContext): TaskSeed[] {
  const seeds: TaskSeed[] = [];
  for (const lead of context.guardAsymmetryLeads ?? []) {
    seeds.push({
      id: `guard-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.sinkName}`)}`,
      source: 'guard-asymmetry',
      hunter: 'access-control',
      score: lead.score,
      primaryFile: lead.weak.file,
      primaryFunction: lead.weak.name,
      primaryNodeId: lead.weak.id,
      attackQuestion: `${lead.weak.name} reaches/writes ${lead.sinkName} with weaker guards than ${lead.strong.name}. Is the missing guard exploitable or an intended public path?`,
      killCondition: 'The weak path is intentionally permissionless, cannot reach the sensitive sink, or an inline/path guard dominates the sink.',
      proofObligations: [
        { kind: 'guard-dominance', question: 'Does any modifier, inline require, role check, or upstream caller guard dominate the weak sink?', evidence: lead.missingGuards.join(', ') },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review', question: 'Do the pre-sink inline guards already enforce the missing sibling guard semantics?', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'path-feasibility', question: 'Can an unprivileged caller execute the weak path to the sink?' },
        { kind: 'impact', question: 'Does the sink mutate authority, balances, settlement, or other durable protocol state?' },
      ],
      relatedHints: [],
      relatedNodeIds: [lead.strong.id],
    });
  }

  for (const lead of context.liabilityOmissionLeads ?? []) {
    seeds.push({
      id: `liability-${slugify(`${lead.valuationFn.id}-${lead.assetSlot}-${lead.liabilitySlot}`)}`,
      source: 'liability-omission',
      hunter: 'accounting-invariants',
      score: lead.score,
      primaryFile: lead.valuationFn.file,
      primaryFunction: lead.valuationFn.name,
      primaryNodeId: lead.valuationFn.id,
      attackQuestion: `Does ${lead.valuationFn.name} omit redeemable liability ${lead.liabilitySlot} when pricing or redeeming assets?`,
      killCondition: `${lead.liabilitySlot} is not a redeemable liability, is netted elsewhere before value movement, or the valuation is not used for mint/redeem/withdraw decisions.`,
      proofObligations: [
        { kind: 'value-movement', question: 'Can the omitted liability affect user payout, share price, or collateralization?', evidence: lead.liabilitySlot },
        { kind: 'state-setup', question: 'What sequence creates divergence between asset and liability state?' },
        { kind: 'invariant-break', question: 'Can mint/redeem/withdraw extract value or cause insolvency from the omission?' },
      ],
      relatedHints: [],
    });
  }

  for (const lead of context.valueMovementGuardLeads ?? []) {
    seeds.push({
      id: `value-move-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.movementSink}`)}`,
      source: 'value-movement-guard',
      hunter: lead.movementKind === 'transferFrom' ? 'token-behavior' : 'access-control',
      score: lead.score,
      primaryFile: lead.weak.file,
      primaryFunction: lead.weak.name,
      primaryNodeId: lead.weak.id,
      attackQuestion: `${lead.weak.name} performs ${lead.movementKind} movement through ${lead.movementSink} with weaker guards than ${lead.strong.name}. Is this an intended public movement path or an unauthorized asset movement path?`,
      killCondition: 'The weak path is intentionally public/self-only, cannot move third-party/protocol value, or an inline/path guard dominates the movement sink.',
      proofObligations: [
        { kind: 'value-movement', question: 'Does the weak path move user/protocol assets, collateral, fees, debt, shares, or settlement value?', evidence: lead.movementSink },
        { kind: 'guard-dominance', question: 'Does any modifier, inline require, role check, pause/denylist check, or upstream caller guard dominate the movement sink?', evidence: lead.missingGuards.join(', ') },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review', question: 'Do the pre-movement inline guards already enforce the missing sibling guard semantics?', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'path-feasibility', question: 'Can an unprivileged actor reach the weak path and supply the inputs needed for value movement?' },
        { kind: 'intended-public-path', question: 'Is this a standard public/self-directed token path rather than protocol authorization logic?' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      relatedHints: [],
      relatedNodeIds: [lead.strong.id],
    });
  }

  for (const lead of context.stateMachineTransitionLeads ?? []) {
    seeds.push({
      id: `state-machine-${slugify(`${lead.weak.file}-${lead.weak.name}-${lead.contract}-${lead.variable}`)}`,
      source: 'state-machine-transition',
      hunter: 'chain-hunter',
      score: lead.score,
      primaryFile: lead.weak.file,
      primaryFunction: lead.weak.name,
      primaryNodeId: lead.weak.id,
      attackQuestion: `${lead.weak.name} mutates ${lead.contract}.${lead.variable}. Can an attacker skip phases, mutate a terminal state, or reorder settlement/redeem flow?`,
      killCondition: 'The transition is intentionally public, self-only, monotonic, terminal-safe, or dominated by an inline/upstream phase guard.',
      proofObligations: [
        { kind: 'state-transition', question: 'What states can the weak path move from and to, and are any forbidden or terminal?', evidence: `${lead.contract}.${lead.variable}` },
        { kind: 'path-feasibility', question: 'Can an unprivileged actor reach the transition with useful inputs?' },
        { kind: 'guard-dominance', question: 'Do inline or upstream phase/role guards dominate the transition?', evidence: lead.missingGuards.join(', ') },
        ...(lead.inlineGuards?.length ? [{ kind: 'inline-guard-review', question: 'Do the pre-transition inline guards already enforce phase/authority constraints?', evidence: inlineGuardEvidence(lead.inlineGuards) }] : []),
        { kind: 'impact', question: 'Does the transition unlock value movement, settlement, redemption, pausing, or authority?' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      relatedHints: [],
      relatedNodeIds: lead.strong ? [lead.strong.id] : [],
    });
  }

  for (const lead of context.signatureReplayLeads ?? []) {
    seeds.push({
      id: `signature-${slugify(`${lead.function.file}-${lead.function.name}`)}`,
      source: 'signature-replay',
      hunter: 'access-control',
      score: lead.score,
      primaryFile: lead.function.file,
      primaryFunction: lead.function.name,
      primaryNodeId: lead.function.id,
      attackQuestion: `${lead.function.name} has signature/nonce/order signals. Can signatures be replayed across cancel/fill, chain/domain, proxy/1271 path, or nonce-consumption ordering?`,
      killCondition: 'Nonce/order state is consumed before effects, scoped by signer/domain/chain/contract/action, deadline is enforced, and all signature paths share identical authorization semantics.',
      proofObligations: [
        { kind: 'digest-binding', question: 'Are signer, domain, chainId, verifying contract, action type, nonce/order, and deadline bound into the signed digest?', evidence: lead.signatureSignals.join(', ') },
        { kind: 'single-use-state', question: 'Is nonce/order/cancel/fill state consumed before or atomically with effects?', evidence: [...lead.nonceSlots, ...lead.orderSlots].join(', ') },
        { kind: 'path-parity', question: 'Do EOA, ERC1271, proxy, safe, permit, and delegated-signer paths enforce equivalent checks?' },
        { kind: 'cross-path-reuse', question: 'Can an attacker replay or reuse a valid signature through another public path?' },
        { kind: 'value-movement', question: 'Does replay cause fill, transfer, claim, withdrawal, approval, or settlement movement?' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      relatedHints: [],
    });
  }

  for (const lead of context.oracleSettlementLeads ?? []) {
    seeds.push({
      id: `oracle-settlement-${slugify(`${lead.function.file}-${lead.function.name}`)}`,
      source: 'oracle-settlement',
      hunter: 'flash-loan',
      score: lead.score,
      primaryFile: lead.function.file,
      primaryFunction: lead.function.name,
      primaryNodeId: lead.function.id,
      attackQuestion: `${lead.function.name} combines oracle/resolution signals with settlement/payout signals. Can stale/manipulated/early oracle state force wrong settlement or payout?`,
      killCondition: 'Oracle value is finalized by trusted dispute/timing flow, freshness bounds are enforced, and incorrect local oracle reads cannot affect redeemable value.',
      proofObligations: [
        { kind: 'oracle-source', question: 'What oracle/source is read and can it be stale, spot-manipulated, disputed, or locally attacker-influenced?', evidence: lead.oracleSignals.join(', ') },
        { kind: 'freshness-finality', question: 'Do timestamp/round/finality/dispute-window checks dominate settlement?' },
        { kind: 'settlement-coupling', question: 'Does the oracle read finalize resolution/settlement state?' },
        { kind: 'manipulation-window', question: 'Is stale/spot/early/disputed value feasible under attacker timing/control?' },
        { kind: 'value-movement', question: 'Can incorrect resolution change payout, redemption, collateral, liquidation, or fee movement?', evidence: lead.settlementSignals.join(', ') },
        { kind: 'guard-dominance', question: 'Are dispute windows, freshness checks, role gates, and finality guards enforced before settlement?' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      relatedHints: [],
    });
  }

  for (const lead of context.callbackValueCompositeLeads ?? []) {
    seeds.push({
      id: `callback-value-${slugify(`${lead.function.file}-${lead.function.name}`)}`,
      source: 'callback-value-composite',
      hunter: 'reentrancy',
      score: lead.score,
      primaryFile: lead.function.file,
      primaryFunction: lead.function.name,
      primaryNodeId: lead.function.id,
      attackQuestion: `${lead.function.name} has write → external/callback → read/write ordering around value signals. Can callback timing or stale state influence value movement?`,
      killCondition: 'The external call cannot re-enter/observe useful state, post-call reads do not affect value/security decisions, or a reentrancy/phase guard dominates the full sequence.',
      proofObligations: [
        { kind: 'callback-control', question: 'Can the external call invoke attacker-controlled code or a token/receiver hook?', evidence: lead.sequence.map((op) => `${op.kind}:${op.target}@${op.line}`).join(' -> ') },
        { kind: 'state-setup', question: 'Which pre-call write can become stale or attacker-influenced across the callback?' },
        { kind: 'post-call-consumption', question: 'Does the post-call read/write influence transfer, mint, burn, withdraw, redeem, claim, fee, collateral, or share accounting?', evidence: lead.valueSignals.join(', ') },
        { kind: 'guard-dominance', question: 'Does a reentrancy lock or phase guard cover all relevant entrypoints?' },
        ...evidenceObligations(lead.missingEvidence, lead.safeEvidence, lead.intendedDesignChecks),
      ],
      relatedHints: [],
    });
  }

  for (const lead of context.approvalDrainLeads ?? []) {
    seeds.push({
      id: `approval-${slugify(`${lead.contract}-${lead.function}`)}`,
      source: 'approval-drain',
      hunter: 'token-behavior',
      score: lead.score,
      primaryFile: lead.file,
      primaryFunction: lead.function,
      line: lead.line,
      attackQuestion: `Can ${lead.contract}.${lead.function} use attacker-controlled dispatch to spend third-party approvals or balances?`,
      killCondition: 'The call target/selector is allowlisted, the protocol never receives third-party approvals, or transferFrom(victim, attacker) cannot be encoded/reached.',
      proofObligations: [
        { kind: 'actor-control', question: 'Does attacker control the external call target and selector?', evidence: lead.slotId },
        { kind: 'approval-custody', question: 'Can users grant standing approval to this contract or does it custody user balances?' },
        { kind: 'guard-dominance', question: 'Does an allowlist or validation guard dominate the external dispatch?' },
      ],
      relatedHints: [],
    });
  }

  for (const hypothesis of context.slotGraphContext?.hypotheses ?? []) {
    const pair = hypothesis.pair;
    const hunter: HunterType =
      pair.reentrant || pair.viaCallback
        ? 'reentrancy'
        : /precision|round|cast|decimals?|scale/i.test(hypothesis.summary)
          ? 'precision-boundaries'
          : 'chain-hunter';
    seeds.push({
      id: `slot-${slugify(hypothesis.hypothesisId)}`,
      source: 'slot-graph',
      hunter,
      score: clamp01(hypothesis.score / 12),
      primaryFile: pair.write.file,
      primaryFunction: pair.write.function,
      line: pair.write.line,
      attackQuestion: `Can the write to ${pair.slotId} in ${pair.write.function} influence the later read in ${pair.read.function} for value, authority, stale-state, or callback impact?`,
      killCondition: 'The write/read cannot be sequenced by an attacker, the read does not affect value/authority, or guards make the sequence unreachable.',
      proofObligations: [
        { kind: 'path-feasibility', question: 'Can attacker sequence the write and read through public/external entrypoints?', evidence: pair.slotId },
        { kind: 'actor-control', question: 'Does attacker control the written value, callback timing, or state transition?' },
        { kind: 'impact', question: 'Does the read consume the slot in a value/authority/security decision?' },
      ],
      relatedHints: [`${pair.read.file}:${pair.read.function}`],
    });
  }

  seeds.push(...semanticDepthSeeds(context.relationalGraph));

  return seeds;
}

function mergeSeeds(seeds: TaskSeed[]): TaskSeed[] {
  const merged = new Map<string, TaskSeed>();
  for (const seed of seeds) {
    const identity = seed.primaryNodeId ?? `${seed.primaryFunction ?? ''}:${seed.line ?? ''}`;
    const key = `${seed.source}::${seed.primaryFile}::${identity}::${seed.hunter}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, seed);
      continue;
    }
    existing.score = Math.max(existing.score, seed.score);
    existing.attackQuestion = `${existing.attackQuestion}\n${seed.attackQuestion}`;
    existing.killCondition = `${existing.killCondition}\n${seed.killCondition}`;
    existing.proofObligations.push(...seed.proofObligations);
    existing.relatedHints.push(...seed.relatedHints);
    existing.relatedNodeIds = [...new Set([...(existing.relatedNodeIds ?? []), ...(seed.relatedNodeIds ?? [])])];
    if (seed.analysisFacts?.length) {
      const facts = new Map((existing.analysisFacts ?? []).map((fact) => [fact.id, fact]));
      for (const fact of seed.analysisFacts) facts.set(fact.id, fact);
      existing.analysisFacts = [...facts.values()];
    }
  }
  const idCounts = new Map<string, number>();
  for (const seed of merged.values()) idCounts.set(seed.id, (idCounts.get(seed.id) ?? 0) + 1);
  return [...merged].map(([key, seed]) => idCounts.get(seed.id)! > 1
    ? { ...seed, id: `${seed.id}-${createHash('sha256').update(key).digest('hex').slice(0, 12)}` }
    : seed);
}

export function buildTargetedDiscoveryTasks(
  context: AuditContext,
  files: FileContent[],
  options: BuildDiscoveryTasksOptions = {},
): DiscoveryTask[] {
  if (process.env.ARGUS_TARGETED_DISCOVERY === 'false') return [];
  const maxTasks = Math.max(0, optionalNonNegativeEnv('ARGUS_TARGETED_DISCOVERY_MAX_TASKS') ?? options.maxTasks ?? 8);
  const maxTasksPerFile = Math.max(1, optionalPositiveEnv('ARGUS_TARGETED_DISCOVERY_MAX_PER_FILE') ?? options.maxTasksPerFile ?? 3);
  const maxSlices = Math.max(2, optionalPositiveEnv('ARGUS_TARGETED_DISCOVERY_MAX_SLICES') ?? options.maxSlicesPerTask ?? 7);

  const perFile = new Map<string, number>();
  const seeds = mergeSeeds([
    ...seedsFromContext(context),
    ...arithmeticBoundarySeeds(files, options.analysisFacts),
  ])
    .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  const tasks: DiscoveryTask[] = [];
  // Reserve at most half the budget for source-family diversity. The remaining
  // slots stay globally score-ranked so eight populated families cannot consume
  // the entire default eight-task budget regardless of hypothesis quality.
  const selectedSeeds = orderSeedsWithSourceReserves(seeds, Math.floor(maxTasks / 2));
  for (const seed of selectedSeeds) {
    if (tasks.length >= maxTasks) break;
    const fileCount = perFile.get(seed.primaryFile) ?? 0;
    if (fileCount >= maxTasksPerFile) continue;
    const sourceSlices = slicesForSeed(seed, files, context.relationalGraph, maxSlices);
    if (sourceSlices.length === 0) continue;
    perFile.set(seed.primaryFile, fileCount + 1);
    tasks.push({
      id: seed.id,
      source: seed.source,
      hunter: seed.hunter,
      score: seed.score,
      primaryFile: seed.primaryFile,
      primaryFunction: seed.primaryFunction,
      attackQuestion: seed.attackQuestion,
      killCondition: seed.killCondition,
      proofObligations: dedupeObligations(seed.proofObligations),
      relatedFiles: [...new Set(sourceSlices.map((slice) => slice.file))],
      sourceSlices,
      analysisFacts: seed.analysisFacts,
    });
  }
  return tasks;
}

function orderSeedsWithSourceReserves(seeds: TaskSeed[], maxReservedSources: number): TaskSeed[] {
  const selected: TaskSeed[] = [];
  const usedIds = new Set<string>();
  const reserveSources: DiscoveryTaskSource[] = [
    'arithmetic-boundary',
    'semantic-depth',
    'approval-drain',
    'value-movement-guard',
    'signature-replay',
    'oracle-settlement',
    'callback-value-composite',
    'state-machine-transition',
  ];
  const reserved = reserveSources
    .map((source) => seeds.find((candidate) => candidate.source === source))
    .filter((seed): seed is TaskSeed => Boolean(seed))
    .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
    .slice(0, Math.max(0, maxReservedSources));
  for (const seed of reserved) {
    selected.push(seed);
    usedIds.add(seed.id);
  }
  for (const seed of seeds) {
    if (usedIds.has(seed.id)) continue;
    selected.push(seed);
    usedIds.add(seed.id);
  }
  return selected;
}

function dedupeObligations(obligations: DiscoveryProofObligation[]): DiscoveryProofObligation[] {
  const seen = new Set<string>();
  const out: DiscoveryProofObligation[] = [];
  for (const obligation of obligations) {
    const key = `${obligation.kind}:${obligation.question}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(obligation);
  }
  return out.slice(0, 8);
}

export function formatDiscoveryTaskPrompt(task: DiscoveryTask, language: string): string {
  const obligations = task.proofObligations
    .map((obligation, index) => `  ${index + 1}. [${obligation.kind}] ${obligation.question}${obligation.evidence ? ` Evidence: ${obligation.evidence}` : ''}`)
    .join('\n');
  const slices = task.sourceSlices.map((slice) => [
    `### ${slice.file}:${slice.startLine}-${slice.endLine}`,
    `Reason: ${slice.reason}`,
    `\`\`\`${language}`,
    slice.content,
    '```',
  ].join('\n')).join('\n\n');

  return [
    '<targeted_discovery_task>',
    `id=${task.id}`,
    `source=${task.source}`,
    `score=${task.score.toFixed(2)}`,
    `primary=${task.primaryFile}${task.primaryFunction ? `:${task.primaryFunction}` : ''}`,
    '',
    'Attack question:',
    task.attackQuestion,
    '',
    'Proof obligations:',
    obligations,
    '',
    'Kill condition:',
    task.killCondition,
    '',
    'Rules:',
    '- This is NOT a broad audit. Only evaluate this suspected path and directly related slices.',
    '- Prefer killing the task if a proof obligation fails.',
    '- If exploitable, emit one concrete finding or candidate using the normal JSON schema.',
    '- If not exploitable, return empty findings/candidates rather than reporting unrelated issues.',
    '- Do not assume the deterministic lead is true; use it only as a search hint.',
    '</targeted_discovery_task>',
    '',
    '<targeted_source_slices>',
    slices,
    '</targeted_source_slices>',
  ].join('\n');
}
