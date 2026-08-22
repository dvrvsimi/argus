import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

import type {
  AttackerControlFact,
  RelationalCallType,
  RelationalGraph,
  RelationalNode,
  RelationalSourceRange,
  SemanticFunctionSummary,
  SemanticOperationFact,
  ValueMovementSite,
} from '../../../types/index.js';
import {
  buildSlitherEnv,
  detectPythonBin,
  detectSlitherVersion,
  detectSolcVersion,
  discoverFrameworkSubtrees,
  isFrameworkRoot,
  reanchorScopeFile,
  resolveScriptPath,
  runApiProbe,
  toPosix,
  validateRepoScopeFiles,
  type SandboxedProcessInvoker,
} from '../../../static-analysis/slot-graph-loader.js';
import { envPositiveInt } from '../../../utils/env.js';
import { runTargetProcess } from '../../../utils/subprocess.js';
import type { TargetExecutionContext } from '../../../utils/execution-context.js';

const SCRIPT_REL_PATH = 'scripts/slither-semantic.py';
const SUPPORTED_SCHEMA = '1.0';

export interface SlitherSemanticOptions {
  repoRoot: string;
  scopeFiles?: string[];
  scopeGlobs?: string[];
  pythonBin?: string;
  timeoutMs?: number;
  skipApiProbe?: boolean;
  /** Audit-scoped execution context (roadmap §3.1). */
  executionContext?: TargetExecutionContext;
  /** Manifest-bound subprocess invoker required by production callers. */
  sandboxInvoker?: SandboxedProcessInvoker;
  /** Project-relative analyzer paths mapped back to audited target paths. */
  scopePathMappings?: ReadonlyArray<{ targetPrefix: string; projectPrefix: string }>;
}

export interface SlitherSemanticResult {
  succeeded: boolean;
  note: string;
  artifact?: SemanticArtifact;
}

interface SemanticArtifact {
  schemaVersion: string;
  extractor: 'slither-semantic';
  generatedAt: string;
  repoPath: string;
  scopeGlobs: string[];
  slitherVersion: string;
  contracts: SemanticContract[];
  stats: {
    contracts: number;
    functions: number;
    operations: number;
    guards: number;
    stateTransitions: number;
    valueMovements: number;
  };
  diagnostics: string[];
}

interface SemanticContract {
  name: string;
  kind: 'contract' | 'library' | 'interface' | string;
  sourceRange?: SemanticSourceRange;
  inherits: string[];
  stateVariables: SemanticStateVariable[];
  functions: SemanticFunction[];
}

interface SemanticSourceRange extends RelationalSourceRange {
  file?: string;
}

interface SemanticStateVariable {
  name: string;
  type: string;
  visibility?: string;
  sourceRange?: SemanticSourceRange;
}

interface SemanticFunction {
  id: string;
  file: string;
  contract: string;
  name: string;
  signature: string;
  visibility: RelationalNode['visibility'] | string;
  mutability?: string;
  modifiers: string[];
  sourceRange?: SemanticSourceRange;
  reads: string[];
  writes: string[];
  isProtected: boolean;
  nodes: unknown[];
  cfgEdges: Array<{ from: string; to: string }>;
  guards: Array<{
    id: string;
    nodeId?: string;
    kind: 'require' | 'assert' | 'if' | 'modifier' | 'revert' | 'unknown';
    condition: string;
    sourceRange?: SemanticSourceRange;
    line?: number;
    dominatesOperationIds?: string[];
  }>;
  operations: SemanticOperationFact[];
  stateTransitions: NonNullable<SemanticFunctionSummary['stateTransitions']>;
  summary: Omit<SemanticFunctionSummary, 'extractor' | 'operations' | 'guards' | 'stateTransitions'>;
}

export async function extractRepoSemanticGraph(
  options: SlitherSemanticOptions,
): Promise<SlitherSemanticResult> {
  const scope = await validateRepoScopeFiles(options.repoRoot, options.scopeFiles);
  if (scope.invalid.length > 0) {
    return {
      succeeded: false,
      note: `scope files must be repo-relative and contained by the repository: ${scope.invalid.slice(0, 3).join(', ')}`,
    };
  }
  options = { ...options, scopeFiles: scope.files };

  const scriptPath = resolveScriptPath(SCRIPT_REL_PATH);
  try {
    await stat(scriptPath);
  } catch {
    return { succeeded: false, note: `semantic script not found at ${scriptPath}` };
  }

  const pythonBin = await detectPythonBin(options.pythonBin);
  if (!options.skipApiProbe) {
    const probe = await runApiProbe(pythonBin, options.executionContext, options.sandboxInvoker);
    if (!probe.ok) {
      return {
        succeeded: false,
        note: probe.fatal
          ? `slither API probe failed: ${probe.fatal}`
          : `slither API probe failed for ${probe.slitherVersion}`,
      };
    }
  }

  const repoRoot = resolve(options.repoRoot);
  if (isFrameworkRoot(repoRoot)) {
    return runSemanticExtractor({
      ...options,
      repoRoot,
      scriptPath,
      pythonBin,
      filePrefix: '',
    });
  }

  const scopeFiles = options.scopeFiles ?? [];
  const subtrees = await discoverFrameworkSubtrees(repoRoot, scopeFiles);
  if (subtrees.length === 0) {
    return runSemanticExtractor({
      ...options,
      repoRoot,
      scriptPath,
      pythonBin,
      filePrefix: '',
    });
  }

  const artifacts: SemanticArtifact[] = [];
  const failures: string[] = [];
  for (const subtree of subtrees) {
    const subtreeScope =
      scopeFiles.length > 0
        ? scopeFiles
            .map((file) => reanchorScopeFile(file, subtree))
            .filter((file): file is string => file !== null)
        : undefined;
    if (scopeFiles.length > 0 && (!subtreeScope || subtreeScope.length === 0)) continue;
    const outcome = await runSemanticExtractor({
      ...options,
      repoRoot: resolve(repoRoot, subtree),
      scriptPath,
      pythonBin,
      scopeFiles: subtreeScope,
      filePrefix: subtree,
    });
    if (outcome.succeeded && outcome.artifact) artifacts.push(outcome.artifact);
    else failures.push(`${subtree}: ${outcome.note}`);
  }

  if (artifacts.length === 0) {
    return {
      succeeded: false,
      note: failures.length > 0
        ? `all semantic subtree extractions failed: ${failures.slice(0, 3).join(' | ')}`
        : 'no semantic subtree intersected scope',
    };
  }

  const combined = combineArtifacts(repoRoot, artifacts);
  if (failures.length > 0) {
    combined.diagnostics.push(`${failures.length}/${subtrees.length} semantic subtree(s) failed: ${failures.slice(0, 3).join(' | ')}`);
  }
  return {
    succeeded: true,
    note: `semantic extracted ${combined.stats.functions} functions across ${artifacts.length} subtree(s)`,
    artifact: combined,
  };
}

export function applySlitherSemanticOverlay(
  graph: RelationalGraph,
  result: SlitherSemanticResult,
): { functionsApplied: number; operationsApplied: number; edgesAdded: number } {
  if (!result.succeeded || !result.artifact) {
    return { functionsApplied: 0, operationsApplied: 0, edgesAdded: 0 };
  }

  const graphIndex = buildGraphIndex(graph);
  const existingEdges = new Set(graph.edges.map((edge) => `${edge.from}:${edge.kind}:${edge.callType ?? ''}:${edge.to}:${edge.line ?? ''}`));
  let functionsApplied = 0;
  let operationsApplied = 0;
  let edgesAdded = 0;

  for (const contract of result.artifact.contracts) {
    upsertContractNode(graph, contract);
    for (const variable of contract.stateVariables) {
      upsertVariableNode(graph, contract, variable);
    }
    for (const semanticFunction of contract.functions) {
      const node = resolveFunctionNode(graph, graphIndex, semanticFunction) ?? upsertFunctionNode(graph, semanticFunction);
      functionsApplied++;
      operationsApplied += semanticFunction.operations.length;
      applyFunctionFacts(node, semanticFunction);
      edgesAdded += addFunctionEdges(graph, existingEdges, node, semanticFunction);
    }
  }

  graph.semanticStats = {
    schemaVersion: result.artifact.schemaVersion,
    extractor: 'slither-semantic',
    functions: result.artifact.stats.functions,
    operations: result.artifact.stats.operations,
    valueMovements: result.artifact.stats.valueMovements,
    guards: result.artifact.stats.guards,
    stateTransitions: result.artifact.stats.stateTransitions,
    diagnostics: result.artifact.diagnostics.slice(0, 24),
  };
  if (functionsApplied > 0) graph.extractor = 'slither';
  return { functionsApplied, operationsApplied, edgesAdded };
}

interface RunSemanticExtractorOptions extends SlitherSemanticOptions {
  scriptPath: string;
  pythonBin: string;
  filePrefix: string;
}

async function runSemanticExtractor(options: RunSemanticExtractorOptions): Promise<SlitherSemanticResult> {
  const timeoutMs = options.timeoutMs ?? envPositiveInt('ARGUS_SEMANTIC_GRAPH_TIMEOUT_MS') ?? 180_000;
  const args = [options.scriptPath, options.repoRoot];
  for (const glob of options.scopeGlobs ?? []) args.push('--scope-glob', glob);
  let tempDir: string | undefined;
  try {
    if (options.scopeFiles && options.scopeFiles.length > 0) {
      // Scope sidecar lives in the per-audit scratch dir when an execution
      // context exists; the finally below removes it on every terminal path.
      tempDir = await mkdtemp(resolve(options.executionContext?.tempDir ?? tmpdir(), 'argus-semantic-'));
      const scopeFile = resolve(tempDir, 'scope-files.json');
      await writeFile(scopeFile, JSON.stringify(options.scopeFiles.map(toPosix)), 'utf-8');
      args.push('--scope-file', scopeFile);
    }
    const extractorEnv = await buildSlitherEnv(options.executionContext, options.sandboxInvoker);
    const invoke = options.sandboxInvoker ?? runTargetProcess;
    const [slitherVersion, solcVersion, processResult] = await Promise.all([
      detectSlitherVersion(options.pythonBin, options.executionContext, options.sandboxInvoker),
      detectSolcVersion(options.executionContext, options.sandboxInvoker),
      // Roadmap §3.3: absolute resolution, hard deadline with process-group
      // kill, bounded capped capture (stdout carries the artifact JSON).
      invoke({
        command: options.pythonBin,
        args,
        cwd: options.repoRoot,
        env: extractorEnv,
        timeoutMs,
        capture: 'full',
      }),
    ]);
    if (processResult.status === 'timeout' || processResult.status === 'startup-timeout') {
      return { succeeded: false, note: `semantic extractor exceeded ${timeoutMs}ms` };
    }
    if (processResult.status === 'spawn-error') {
      return { succeeded: false, note: `semantic extractor failed to start: ${processResult.error ?? options.pythonBin}` };
    }
    if (processResult.code !== 0) {
      return {
        succeeded: false,
        note: parseExtractorFailure(processResult.stderr, processResult.code),
      };
    }
    if (processResult.status !== 'ok') {
      return { succeeded: false, note: processResult.error ?? `sandbox rejected semantic extractor result (${processResult.status})` };
    }
    if (processResult.stdoutTruncated) {
      return { succeeded: false, note: `semantic extractor stdout exceeded the capture bound (${processResult.stdoutBytes} bytes)` };
    }
    const parsed = JSON.parse(processResult.stdout) as unknown;
    if (!isSemanticArtifact(parsed)) {
      return { succeeded: false, note: 'semantic extractor output did not match schema' };
    }
    const artifact = remapArtifactFiles(
      prefixArtifactFiles(parsed, options.filePrefix),
      options.scopePathMappings,
      options.repoRoot,
    );
    artifact.diagnostics.push(`toolchain: slither=${slitherVersion} solc=${solcVersion}`);
    return {
      succeeded: true,
      note: `semantic extracted ${artifact.stats.functions} functions, ${artifact.stats.operations} operations`,
      artifact,
    };
  } catch (error) {
    return { succeeded: false, note: `semantic extractor error: ${error instanceof Error ? error.message : String(error)}` };
  } finally {
    if (tempDir) {
      try {
        await rm(tempDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }
}

function parseExtractorFailure(stderr: string, code: number | null): string {
  try {
    const parsed = JSON.parse(stderr) as { error?: string; detail?: string };
    return `${parsed.error ?? `exit ${code}`}: ${parsed.detail ?? stderr.slice(0, 300)}`;
  } catch {
    return stderr.trim() || `semantic extractor exited with code ${code}`;
  }
}

function isSemanticArtifact(value: unknown): value is SemanticArtifact {
  if (!value || typeof value !== 'object') return false;
  const artifact = value as Partial<SemanticArtifact>;
  return (
    artifact.schemaVersion === SUPPORTED_SCHEMA &&
    artifact.extractor === 'slither-semantic' &&
    Array.isArray(artifact.contracts) &&
    !!artifact.stats &&
    typeof artifact.stats.functions === 'number'
  );
}

function combineArtifacts(repoRoot: string, artifacts: SemanticArtifact[]): SemanticArtifact {
  const contracts = artifacts.flatMap((artifact) => artifact.contracts);
  const functions = contracts.flatMap((contract) => contract.functions);
  const operations = functions.flatMap((semanticFunction) => semanticFunction.operations);
  return {
    schemaVersion: SUPPORTED_SCHEMA,
    extractor: 'slither-semantic',
    generatedAt: new Date().toISOString(),
    repoPath: repoRoot,
    scopeGlobs: [...new Set(artifacts.flatMap((artifact) => artifact.scopeGlobs))],
    slitherVersion: artifacts.find((artifact) => artifact.slitherVersion !== 'unknown')?.slitherVersion ?? 'unknown',
    contracts,
    stats: {
      contracts: contracts.length,
      functions: functions.length,
      operations: operations.length,
      guards: functions.reduce((sum, semanticFunction) => sum + semanticFunction.guards.length, 0),
      stateTransitions: functions.reduce((sum, semanticFunction) => sum + semanticFunction.stateTransitions.length, 0),
      valueMovements: operations.filter((operation) => operation.movement).length,
    },
    diagnostics: artifacts.flatMap((artifact) => artifact.diagnostics),
  };
}

function prefixArtifactFiles(artifact: SemanticArtifact, prefix: string): SemanticArtifact {
  if (!prefix) return artifact;
  const prefixed = JSON.parse(JSON.stringify(artifact)) as SemanticArtifact;
  const prefixPath = toPosix(prefix);
  const prefixFile = (file: string): string => (file ? `${prefixPath}/${toPosix(file)}` : file);
  const prefixId = (id: string | undefined): string | undefined => (id ? prefixFile(id) : id);
  const applyPrefix = (range: SemanticSourceRange | undefined): void => {
    if (range?.file) range.file = prefixFile(range.file);
  };
  for (const contract of prefixed.contracts) {
    applyPrefix(contract.sourceRange);
    for (const variable of contract.stateVariables) applyPrefix(variable.sourceRange);
    for (const semanticFunction of contract.functions) {
      semanticFunction.file = prefixFile(semanticFunction.file);
      semanticFunction.id = prefixFile(semanticFunction.id);
      applyPrefix(semanticFunction.sourceRange);
      for (const node of semanticFunction.nodes) {
        if (node && typeof node === 'object' && 'id' in node) {
          (node as { id?: string }).id = prefixId((node as { id?: string }).id);
        }
        if (node && typeof node === 'object' && 'sourceRange' in node) {
          applyPrefix((node as { sourceRange?: SemanticSourceRange }).sourceRange);
        }
      }
      semanticFunction.cfgEdges = semanticFunction.cfgEdges.map((edge) => ({
        from: prefixId(edge.from) ?? edge.from,
        to: prefixId(edge.to) ?? edge.to,
      }));
      for (const guard of semanticFunction.guards) {
        guard.id = prefixId(guard.id) ?? guard.id;
        guard.nodeId = prefixId(guard.nodeId);
        guard.dominatesOperationIds = guard.dominatesOperationIds?.map((id) => prefixId(id) ?? id);
        applyPrefix(guard.sourceRange);
      }
      for (const operation of semanticFunction.operations) {
        operation.id = prefixId(operation.id) ?? operation.id;
        applyPrefix(operation.sourceRange as SemanticSourceRange | undefined);
      }
      for (const transition of semanticFunction.stateTransitions) {
        const prefixedTransition = transition as typeof transition & { operationId?: string; guardOperationIds?: string[] };
        prefixedTransition.operationId = prefixId(prefixedTransition.operationId);
        prefixedTransition.guardOperationIds = prefixedTransition.guardOperationIds?.map((id) => prefixId(id) ?? id);
        applyPrefix(transition.sourceRange as SemanticSourceRange | undefined);
      }
    }
  }
  return prefixed;
}

function remapArtifactPath(
  value: string,
  mappings: SlitherSemanticOptions['scopePathMappings'],
): string {
  if (!mappings || mappings.length === 0) return value;
  const normalized = toPosix(value);
  const match = [...mappings]
    .sort((left, right) => right.projectPrefix.length - left.projectPrefix.length)
    .find(({ projectPrefix }) => projectPrefix === '.' || normalized === projectPrefix || normalized.startsWith(`${projectPrefix}/`));
  if (!match) return normalized;
  const suffix = match.projectPrefix === '.' ? normalized : normalized.slice(match.projectPrefix.length).replace(/^\//u, '');
  return match.targetPrefix === '.' ? suffix : [match.targetPrefix, suffix].filter(Boolean).join('/');
}

function remapArtifactFiles(
  artifact: SemanticArtifact,
  mappings: SlitherSemanticOptions['scopePathMappings'],
  targetRepoRoot: string,
): SemanticArtifact {
  if (!mappings || mappings.length === 0) return artifact;
  const remapRange = (range: SemanticSourceRange | undefined): void => {
    if (range?.file) range.file = remapArtifactPath(range.file, mappings);
  };
  const remapId = (id: string | undefined): string | undefined => {
    if (!id) return id;
    const separator = id.indexOf('::');
    return separator < 0
      ? remapArtifactPath(id, mappings)
      : `${remapArtifactPath(id.slice(0, separator), mappings)}${id.slice(separator)}`;
  };
  artifact.repoPath = targetRepoRoot;
  for (const contract of artifact.contracts) {
    remapRange(contract.sourceRange);
    contract.stateVariables.forEach((variable) => remapRange(variable.sourceRange));
    for (const semanticFunction of contract.functions) {
      semanticFunction.file = remapArtifactPath(semanticFunction.file, mappings);
      semanticFunction.id = remapId(semanticFunction.id) ?? semanticFunction.id;
      remapRange(semanticFunction.sourceRange);
      for (const node of semanticFunction.nodes) {
        if (node && typeof node === 'object' && 'id' in node) {
          (node as { id?: string }).id = remapId((node as { id?: string }).id);
        }
        if (node && typeof node === 'object' && 'sourceRange' in node) {
          remapRange((node as { sourceRange?: SemanticSourceRange }).sourceRange);
        }
      }
      semanticFunction.cfgEdges = semanticFunction.cfgEdges.map((edge) => ({
        from: remapId(edge.from) ?? edge.from,
        to: remapId(edge.to) ?? edge.to,
      }));
      for (const guard of semanticFunction.guards) {
        guard.id = remapId(guard.id) ?? guard.id;
        guard.nodeId = remapId(guard.nodeId);
        guard.dominatesOperationIds = guard.dominatesOperationIds?.map((id) => remapId(id) ?? id);
        remapRange(guard.sourceRange);
      }
      for (const operation of semanticFunction.operations) {
        operation.id = remapId(operation.id) ?? operation.id;
        remapRange(operation.sourceRange as SemanticSourceRange | undefined);
      }
      for (const transition of semanticFunction.stateTransitions) {
        const record = transition as typeof transition & { operationId?: string; guardOperationIds?: string[] };
        record.operationId = remapId(record.operationId);
        record.guardOperationIds = record.guardOperationIds?.map((id) => remapId(id) ?? id);
        remapRange(transition.sourceRange as SemanticSourceRange | undefined);
      }
    }
  }
  return artifact;
}

function normalizeRange(range: SemanticSourceRange | undefined): RelationalSourceRange | undefined {
  if (!range) return undefined;
  return {
    startLine: range.startLine,
    endLine: range.endLine,
    startColumn: range.startColumn,
    endColumn: range.endColumn,
    startOffset: range.startOffset,
    length: range.length,
    extractor: 'slither',
  };
}

function rangeFile(range: SemanticSourceRange | undefined, fallback: string): string {
  return toPosix(range?.file || fallback);
}

function buildGraphIndex(graph: RelationalGraph): Map<string, RelationalNode> {
  const index = new Map<string, RelationalNode>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    index.set(`${node.file}::${node.contract}::${node.signature ?? `${node.name}()`}`, node);
    index.set(`${node.file}::${node.contract}::${node.name}`, node);
  }
  return index;
}

function resolveFunctionNode(
  graph: RelationalGraph,
  index: Map<string, RelationalNode>,
  semanticFunction: SemanticFunction,
): RelationalNode | undefined {
  return (
    graph.nodes.get(semanticFunction.id) ??
    index.get(`${semanticFunction.file}::${semanticFunction.contract}::${semanticFunction.signature}`) ??
    index.get(`${semanticFunction.file}::${semanticFunction.contract}::${semanticFunction.name}`)
  );
}

function upsertContractNode(graph: RelationalGraph, contract: SemanticContract): void {
  const file = rangeFile(contract.sourceRange, '');
  if (!file) return;
  const id = `${file}::${contract.name}`;
  const existing = graph.nodes.get(id);
  if (existing) {
    existing.sourceRange = normalizeRange(contract.sourceRange) ?? existing.sourceRange;
    existing.inherits = dedupe([...(existing.inherits ?? []), ...contract.inherits]);
    existing.contractType = normalizeContractType(contract.kind);
    return;
  }
  graph.nodes.set(id, {
    id,
    file,
    contract: contract.name,
    name: contract.name,
    kind: 'contract',
    contractType: normalizeContractType(contract.kind),
    line: contract.sourceRange?.startLine,
    sourceRange: normalizeRange(contract.sourceRange),
    inherits: contract.inherits,
  });
}

function upsertVariableNode(graph: RelationalGraph, contract: SemanticContract, variable: SemanticStateVariable): void {
  const file = rangeFile(variable.sourceRange, rangeFile(contract.sourceRange, ''));
  if (!file) return;
  const id = `${file}::${contract.name}::var::${variable.name}`;
  const existing = graph.nodes.get(id);
  if (existing) {
    existing.declType = variable.type || existing.declType;
    existing.sourceRange = normalizeRange(variable.sourceRange) ?? existing.sourceRange;
    return;
  }
  graph.nodes.set(id, {
    id,
    file,
    contract: contract.name,
    name: variable.name,
    kind: 'variable',
    declType: variable.type,
    line: variable.sourceRange?.startLine,
    sourceRange: normalizeRange(variable.sourceRange),
  });
}

function upsertFunctionNode(graph: RelationalGraph, semanticFunction: SemanticFunction): RelationalNode {
  const id = semanticFunction.id;
  const existing = graph.nodes.get(id);
  if (existing) return existing;
  const node: RelationalNode = {
    id,
    file: semanticFunction.file,
    contract: semanticFunction.contract,
    name: semanticFunction.name,
    kind: 'function',
    line: semanticFunction.sourceRange?.startLine,
    sourceRange: normalizeRange(semanticFunction.sourceRange),
    signature: semanticFunction.signature,
    visibility: normalizeVisibility(semanticFunction.visibility),
    mutability: normalizeMutability(semanticFunction.mutability),
    modifiers: semanticFunction.modifiers,
    roles: semanticFunction.modifiers.flatMap(extractRoleNames),
    reads: [],
    writes: [],
    calls: [],
    temporalOrdering: [],
  };
  graph.nodes.set(id, node);
  return node;
}

function applyFunctionFacts(node: RelationalNode, semanticFunction: SemanticFunction): void {
  node.file = semanticFunction.file || node.file;
  node.contract = semanticFunction.contract || node.contract;
  node.signature = semanticFunction.signature || node.signature;
  node.visibility = normalizeVisibility(semanticFunction.visibility);
  node.mutability = normalizeMutability(semanticFunction.mutability) ?? node.mutability;
  node.sourceRange = normalizeRange(semanticFunction.sourceRange) ?? node.sourceRange;
  node.line = semanticFunction.sourceRange?.startLine ?? node.line;
  node.modifiers = dedupe([...(node.modifiers ?? []), ...semanticFunction.modifiers]);
  node.roles = dedupe([...(node.roles ?? []), ...semanticFunction.modifiers.flatMap(extractRoleNames)]);
  node.reads = dedupe([...(node.reads ?? []), ...semanticFunction.reads.map((slot) => semanticStorageKey(node, slot))]);
  node.writes = dedupe([...(node.writes ?? []), ...semanticFunction.writes.map((slot) => semanticStorageKey(node, slot))]);
  const callOperations = semanticFunction.operations.filter((operation) => operation.kind === 'call' && operation.target);
  node.calls = dedupe([...(node.calls ?? []), ...callOperations.map((operation) => operation.target as string)]);
  node.requires = dedupe([
    ...(node.requires ?? []),
    ...semanticFunction.guards
      .filter((guard) => guard.kind === 'require' || guard.kind === 'assert' || guard.kind === 'if')
      .map((guard) => guard.condition)
      .filter(Boolean),
  ]).slice(0, 24);
  node.hasLowLevelCall = Boolean(
    node.hasLowLevelCall ||
    semanticFunction.summary.lowLevelCallCount > 0 ||
    callOperations.some((operation) => operation.callType === 'delegatecall' || operation.irType === 'LowLevelCall'),
  );
  node.temporalOrdering = mergeTemporalOrdering(node.temporalOrdering ?? [], semanticFunction.operations);
  node.controlFacts = mergeControlFacts(node.controlFacts ?? [], controlFactsFromSemantic(semanticFunction));
  node.semanticSummary = {
    extractor: 'slither-semantic',
    nodeIds: semanticFunction.nodes
      .map((record) => (record && typeof record === 'object' && 'id' in record ? String((record as { id: unknown }).id) : ''))
      .filter(Boolean),
    cfgNodeCount: semanticFunction.summary.cfgNodeCount,
    operationCount: semanticFunction.summary.operationCount,
    externalCallCount: semanticFunction.summary.externalCallCount,
    lowLevelCallCount: semanticFunction.summary.lowLevelCallCount,
    valueMovementCount: semanticFunction.summary.valueMovementCount,
    guardCount: semanticFunction.summary.guardCount,
    transitionCount: semanticFunction.summary.transitionCount,
    guards: semanticFunction.guards.map((guard) => ({
      id: guard.id,
      kind: guard.kind,
      condition: guard.condition,
      sourceRange: normalizeRange(guard.sourceRange),
      line: guard.line,
      dominatesOperationIds: guard.dominatesOperationIds,
    })).slice(0, 32),
    operations: semanticFunction.operations.map(normalizeSemanticOperation).slice(0, 96),
    stateTransitions: semanticFunction.stateTransitions.map((transition) => ({
      ...transition,
      sourceRange: normalizeRange(transition.sourceRange as SemanticSourceRange | undefined),
    })).slice(0, 32),
  };
}

function semanticStorageKey(node: RelationalNode, slot: string): string {
  if (slot.startsWith('state::')) return slot;
  return node.contract ? `state::${node.contract}::${slot}` : slot;
}

function addFunctionEdges(
  graph: RelationalGraph,
  existingEdges: Set<string>,
  node: RelationalNode,
  semanticFunction: SemanticFunction,
): number {
  let added = 0;
  const addEdge = (to: string, kind: 'reads' | 'writes' | 'calls' | 'transitions', line?: number, callType?: RelationalCallType): void => {
    const key = `${node.id}:${kind}:${callType ?? ''}:${to}:${line ?? ''}`;
    if (existingEdges.has(key)) return;
    existingEdges.add(key);
    graph.edges.push({ from: node.id, to, kind, line, callType });
    added++;
  };
  for (const operation of semanticFunction.operations) {
    if (operation.kind === 'read') {
      for (const read of operation.reads ?? (operation.target ? [operation.target] : [])) addEdge(semanticStorageKey(node, read), 'reads', operation.line);
    } else if (operation.kind === 'write' || operation.kind === 'transition') {
      for (const write of operation.writes ?? (operation.target ? [operation.target] : [])) addEdge(semanticStorageKey(node, write), 'writes', operation.line);
      if (operation.kind === 'transition') {
        for (const write of operation.writes ?? (operation.target ? [operation.target] : [])) {
          addEdge(semanticStorageKey(node, write), 'transitions', operation.line);
        }
      }
    } else if (operation.kind === 'call' && operation.target) {
      addEdge(operation.target, 'calls', operation.line, operation.callType);
    }
  }
  return added;
}

function normalizeSemanticOperation(operation: SemanticOperationFact): SemanticOperationFact {
  return {
    ...operation,
    sourceRange: normalizeRange(operation.sourceRange as SemanticSourceRange | undefined),
    movement: operation.movement ? normalizeMovement(operation.movement) : undefined,
  };
}

function normalizeMovement(movement: ValueMovementSite): ValueMovementSite {
  return movement;
}

function mergeTemporalOrdering(
  existing: NonNullable<RelationalNode['temporalOrdering']>,
  operations: SemanticOperationFact[],
): NonNullable<RelationalNode['temporalOrdering']> {
  const out = [...existing];
  const seen = new Set(existing.map((operation) => `${operation.kind}:${operation.target}:${operation.line}`));
  for (const operation of operations) {
    if (operation.kind !== 'read' && operation.kind !== 'write' && operation.kind !== 'call') continue;
    if (!operation.target || !operation.line) continue;
    const key = `${operation.kind}:${operation.target}:${operation.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      kind: operation.kind,
      target: operation.target,
      line: operation.line,
      receiver: operation.receiver,
      method: operation.method,
      args: operation.args,
    });
  }
  return out.sort((left, right) => left.line - right.line).slice(0, 64);
}

function controlFactsFromSemantic(semanticFunction: SemanticFunction): AttackerControlFact[] {
  const facts: AttackerControlFact[] = [];
  for (const operation of semanticFunction.operations) {
    const taintSources = operation.taintSources ?? [];
    if (taintSources.length > 0) {
      const subjectKind =
        operation.kind === 'call'
          ? 'call-target'
          : operation.kind === 'write' || operation.kind === 'transition'
            ? 'storage-write'
            : 'unknown';
      facts.push({
        actor: 'attacker',
        strength: 'derived',
        reason: `SlithIR dependency from parameter(s): ${taintSources.join(', ')}`,
        subject: operation.target ?? operation.expression ?? operation.id,
        subjectKind,
        line: operation.line,
      });
    }
    if (operation.movement) {
      for (const arg of [operation.movement.sender, operation.movement.recipient, operation.movement.quantity]) {
        if (!arg?.expression) continue;
        if (arg.control) {
          facts.push({
            actor: arg.control.actor,
            strength: arg.control.strength,
            reason: arg.control.reason,
            subject: arg.expression,
            subjectKind: 'movement-arg',
            line: operation.line,
          });
          continue;
        }
        if (taintSources.length === 0) continue;
        facts.push({
          actor: 'attacker',
          strength: 'derived',
          reason: `Movement argument is in a SlithIR-tainted operation (${taintSources.join(', ')})`,
          subject: arg.expression,
          subjectKind: 'movement-arg',
          line: operation.line,
        });
      }
    }
  }
  return facts;
}

function mergeControlFacts(existing: AttackerControlFact[], added: AttackerControlFact[]): AttackerControlFact[] | undefined {
  const seen = new Set<string>();
  const out: AttackerControlFact[] = [];
  for (const fact of [...existing, ...added]) {
    const key = `${fact.subjectKind}:${fact.subject}:${fact.line ?? ''}:${fact.actor}:${fact.strength}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(fact);
  }
  return out.length > 0 ? out.slice(0, 64) : undefined;
}

function normalizeContractType(kind: string): RelationalNode['contractType'] {
  return kind === 'library' || kind === 'interface' ? kind : 'contract';
}

function normalizeVisibility(visibility: string | undefined): RelationalNode['visibility'] {
  return visibility === 'public' || visibility === 'external' || visibility === 'internal' || visibility === 'private'
    ? visibility
    : 'unknown';
}

function normalizeMutability(mutability: string | undefined): string | undefined {
  if (!mutability) return undefined;
  if (mutability === 'True') return 'view';
  if (mutability === 'False') return undefined;
  return mutability;
}

function extractRoleNames(modifier: string): string[] {
  const roles: string[] = [];
  for (const match of modifier.matchAll(/onlyRole\s*\(\s*([A-Z_][A-Z0-9_]*)/g)) {
    roles.push(match[1]);
  }
  return roles;
}

function dedupe(values: string[]): string[] {
  return [...new Set(values.filter(Boolean))];
}
