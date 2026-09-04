/**
 * Context Expansion (Feature 4)
 *
 * SCALM-inspired hierarchical slicing with PriceSleuth-inspired
 * backward/forward state dependency tracing.
 *
 * Three concentric rings of context:
 *   Ring 1: Target function (already loaded — the selected files)
 *   Ring 2: Direct call dependencies + inheritance chain
 *   Ring 3: Cross-function state dependency (read→write, write→read)
 *
 * Additionally discovers unresolved cross-contract dependencies
 * (interface calls where the implementation is unknown) and emits
 * them as adversarial assumptions for hunter preamble injection.
 *
 * Research grounding:
 *   - SCALM (AAAI 2025): context-aware function-level slicing
 *   - PriceSleuth (2025): PEPG backward/forward dependency analysis
 *   - SmartState (ISSTA 2023): fine-grained state dependency graphs
 */

import { extractCallGraph, type CallGraph, type StateAccess, type FileContent } from './deterministic.js';
import type { ChainType } from '../types/index.js';
import { dirname, basename, join } from 'path';
import { isRuntimeArtifactPath } from './scope-resolver.js';
import { extractSolidityImportSpecifiers } from './source-imports.js';

// ─── Types ──────────────────────────────────────────────────────────────────

export interface ContextRing {
  ring: 1 | 2 | 3;
  files: Array<{
    path: string;
    reason: string;
    functions: string[];
  }>;
}

export interface StateDependency {
  /** Function that writes the state variable */
  writer: { file: string; function: string };
  /** The state variable */
  variable: string;
  /** Function that reads the state variable */
  reader: { file: string; function: string };
  /** Whether the writer is externally callable (attacker can trigger) */
  writerIsExternal: boolean;
}

export interface UnresolvedDependency {
  /** The function making the interface call */
  caller: { file: string; function: string };
  /** The interface call expression (e.g., IOracle(oracle).getExchangeRate()) */
  callExpression: string;
  /** The interface type (e.g., IOracle) */
  interfaceType: string;
  /** How the interface reference is bound (constructor, setter, etc.) */
  binding: string;
  /** Candidate implementations found in scope (if any) */
  candidates: Array<{ file: string; contract: string }>;
  /** Adversarial assumption when no resolution is possible */
  assumption: string;
}

export interface ExpandedContext {
  originalFiles: string[];
  rings: ContextRing[];
  /** Flattened additional files with priority from ring number */
  additionalFiles: Array<{
    path: string;
    reason: string;
    ring: 1 | 2 | 3;
    relevantFunctions: string[];
    /** Bytes materialized under the repository access boundary. */
    content: string;
    chars: number;
  }>;
  /** State dependency edges discovered (for hunter context injection) */
  stateDependencies: StateDependency[];
  /** Interface calls where the implementation couldn't be resolved */
  unresolvedDependencies: UnresolvedDependency[];
  totalChars: number;
  truncated: boolean;
}

// ─── Ring 2: Direct Dependency Resolution ───────────────────────────────────

/**
 * Extract import/inheritance targets from source content.
 * Handles Solidity imports, Rust use/mod, and cross-references.
 */
function extractImports(content: string, chain: ChainType): string[] {
  const imports: string[] = [];

  if (chain === 'evm') {
    // Solidity: import "./Foo.sol"; import {Bar} from "./Baz.sol";
    imports.push(...extractSolidityImportSpecifiers(content));
    // Solidity inheritance: contract Foo is Bar, Baz {
    const inheritRe = /contract\s+\w+\s+is\s+([^{]+)\s*\{/g;
    let m;
    while ((m = inheritRe.exec(content)) !== null) {
      const bases = m[1].split(',').map(s => s.trim().split('(')[0].trim());
      imports.push(...bases);
    }
  } else if (chain === 'solana' || chain === 'stellar') {
    // Rust: use crate::foo; mod bar; use super::baz;
    const useRe = /use\s+(?:crate|super)::(\w+)/g;
    let m;
    while ((m = useRe.exec(content)) !== null) {
      imports.push(m[1]);
    }
    const modRe = /mod\s+(\w+)\s*;/g;
    while ((m = modRe.exec(content)) !== null) {
      imports.push(m[1]);
    }
  }

  return imports;
}

/**
 * Resolve direct dependencies from call graph edges and source imports.
 * Ring 2 = functions called by target + functions calling target + inherited bases.
 */
function resolveDirectDependencies(
  selectedFiles: FileContent[],
  callGraph: CallGraph,
  allRepoFiles: string[],
  chain: ChainType,
): ContextRing {
  const selectedPaths = new Set(selectedFiles.map(f => f.path));
  const visiblePaths = new Set(allRepoFiles.filter((path) => !isRuntimeArtifactPath(path)));
  const additionalFiles = new Map<string, { reasons: Set<string>; functions: Set<string> }>();

  // Helper to add a file with reason
  function addFile(path: string, reason: string, func?: string) {
    if (selectedPaths.has(path) || !visiblePaths.has(path)) return; // already in scope or outside policy-visible set
    if (!additionalFiles.has(path)) {
      additionalFiles.set(path, { reasons: new Set(), functions: new Set() });
    }
    const entry = additionalFiles.get(path)!;
    entry.reasons.add(reason);
    if (func) entry.functions.add(func);
  }

  // 1. Call graph edges: functions in selected files that call functions in other files
  for (const edge of callGraph.edges) {
    if (selectedPaths.has(edge.caller.file)) {
      // Outgoing call — find the callee's file
      const calleeFile = findFileForFunction(edge.callee, callGraph, allRepoFiles);
      if (calleeFile) {
        addFile(calleeFile, `called by ${edge.caller.function}`, edge.callee);
      }
    }
  }

  // 2. Reverse edges: functions in other files that call functions in selected files
  for (const edge of callGraph.edges) {
    if (selectedPaths.has(edge.caller.file)) continue;
    // Check if callee is a function in one of our selected files
    const calleeInScope = callGraph.functions.some(
      f => selectedPaths.has(f.file) && f.name === edge.callee
    );
    if (calleeInScope) {
      addFile(edge.caller.file, `calls into scoped function ${edge.callee}`, edge.caller.function);
    }
  }

  // 3. Import/inheritance resolution
  for (const file of selectedFiles) {
    const importTargets = extractImports(file.content, chain);
    for (const target of importTargets) {
      const resolved = resolveImportPath(target, file.path, allRepoFiles, chain);
      if (resolved && !selectedPaths.has(resolved)) {
        addFile(resolved, `imported/inherited by ${basename(file.path)}`);
      }
    }
  }

  return {
    ring: 2,
    files: Array.from(additionalFiles.entries()).map(([path, info]) => ({
      path,
      reason: Array.from(info.reasons).join('; '),
      functions: Array.from(info.functions),
    })),
  };
}

/**
 * Find which file a function lives in, using the call graph's function scope data.
 */
function findFileForFunction(
  funcName: string,
  callGraph: CallGraph,
  allRepoFiles: string[],
): string | null {
  // First try exact match in call graph function scopes
  const match = callGraph.functions.find(f => f.name === funcName);
  if (match) return match.file;

  // For cross-contract calls like "Contract.function", try matching the contract name
  const dotIdx = funcName.indexOf('.');
  if (dotIdx > 0) {
    const contractName = funcName.slice(0, dotIdx);
    // Look for a file named after the contract
    const candidate = allRepoFiles.find(f =>
      basename(f).replace(/\.\w+$/, '').toLowerCase() === contractName.toLowerCase()
    );
    if (candidate) return candidate;
  }

  return null;
}

/**
 * Resolve an import path to an actual file in the repo.
 */
function resolveImportPath(
  importTarget: string,
  fromFile: string,
  allRepoFiles: string[],
  chain: ChainType,
): string | null {
  if (chain === 'evm') {
    // Relative Solidity imports
    if (importTarget.startsWith('.')) {
      const dir = dirname(fromFile);
      const resolved = join(dir, importTarget).replace(/\\/g, '/');
      return allRepoFiles.find(f => f === resolved || f.endsWith(resolved)) || null;
    }
    // Named imports (e.g., "@openzeppelin/..." or contract name)
    const target = importTarget.replace(/\.sol$/, '');
    return allRepoFiles.find(f =>
      f.endsWith(`/${target}.sol`) || f.endsWith(`/${importTarget}`)
    ) || null;
  }

  // Rust module resolution
  const modFile = allRepoFiles.find(f =>
    f.endsWith(`/${importTarget}.rs`) || f.endsWith(`/${importTarget}/mod.rs`)
  );
  return modFile || null;
}

// ─── Ring 3: State Dependency Resolution ────────────────────────────────────

/**
 * Cross-function state dependency resolution.
 * PriceSleuth-inspired backward/forward analysis using Argus's
 * existing state access data from deterministic Pass 5.
 *
 * For each function in selected files:
 *   BACKWARD: state variables READ → functions that WRITE them
 *   FORWARD: state variables WRITTEN → functions that READ them
 */
function resolveStateDependencies(
  selectedFiles: FileContent[],
  callGraph: CallGraph,
  allRepoFiles: string[],
  maxDepth: number = 2,
): { ring: ContextRing; dependencies: StateDependency[]; unresolved: UnresolvedDependency[] } {
  const selectedPaths = new Set(selectedFiles.map(f => f.path));
  const visiblePaths = new Set(allRepoFiles.filter((path) => !isRuntimeArtifactPath(path)));
  const dependencies: StateDependency[] = [];
  const dependencyKeys = new Set<string>();
  const additionalFiles = new Map<string, { reasons: Set<string>; functions: Set<string> }>();
  const unresolved: UnresolvedDependency[] = [];

  // Index state accesses by variable for fast lookup
  const writersByVar = new Map<string, StateAccess[]>();
  const readersByVar = new Map<string, StateAccess[]>();

  for (const sa of callGraph.stateAccesses) {
    const varName = sa.state.toLowerCase();
    if (sa.accessType === 'write') {
      if (!writersByVar.has(varName)) writersByVar.set(varName, []);
      writersByVar.get(varName)!.push(sa);
    } else {
      if (!readersByVar.has(varName)) readersByVar.set(varName, []);
      readersByVar.get(varName)!.push(sa);
    }
  }

  // Helper to check if a function is externally callable
  function isExternal(funcName: string): boolean {
    const scope = callGraph.functions.find(f => f.name === funcName);
    return scope ? scope.visibility === 'public' : true; // conservative: unknown = public
  }

  function addFile(path: string, reason: string, func?: string): boolean {
    if (selectedPaths.has(path) || !visiblePaths.has(path)) return false;
    const isNew = !additionalFiles.has(path);
    if (!additionalFiles.has(path)) {
      additionalFiles.set(path, { reasons: new Set(), functions: new Set() });
    }
    const entry = additionalFiles.get(path)!;
    entry.reasons.add(reason);
    if (func) entry.functions.add(func);
    return isNew;
  }

  const recordDependency = (writer: StateAccess, reader: StateAccess, variable: string): void => {
    const key = `${writer.file}\0${writer.function}\0${reader.file}\0${reader.function}\0${variable.toLowerCase()}`;
    if (dependencyKeys.has(key)) return;
    dependencyKeys.add(key);
    dependencies.push({
      writer: { file: writer.file, function: writer.function },
      variable,
      reader: { file: reader.file, function: reader.function },
      writerIsExternal: isExternal(writer.function),
    });
  };

  // Expand state-connected files breadth-first. Depth 1 is the prior direct
  // behavior; larger values follow state dependencies discovered in the
  // preceding ring without allowing an unbounded repository walk.
  const exploredPaths = new Set<string>();
  let frontier = new Set(selectedPaths);
  const boundedDepth = Math.max(0, Math.floor(maxDepth));
  for (let depth = 0; depth < boundedDepth && frontier.size > 0; depth++) {
    const nextFrontier = new Set<string>();
    const frontierAccesses = callGraph.stateAccesses.filter((sa) => frontier.has(sa.file));

    for (const read of frontierAccesses.filter((sa) => sa.accessType === 'read')) {
      for (const writer of writersByVar.get(read.state.toLowerCase()) ?? []) {
        if (writer.file === read.file && writer.function === read.function) continue;
        if (!visiblePaths.has(writer.file)) continue;
        recordDependency(writer, read, read.state);
        if (addFile(writer.file, `writes ${read.state} (read by ${read.function})`, writer.function)) {
          nextFrontier.add(writer.file);
        }
      }
    }

    for (const write of frontierAccesses.filter((sa) => sa.accessType === 'write')) {
      for (const reader of readersByVar.get(write.state.toLowerCase()) ?? []) {
        if (reader.file === write.file && reader.function === write.function) continue;
        if (!visiblePaths.has(reader.file)) continue;
        recordDependency(write, reader, write.state);
        if (addFile(reader.file, `reads ${write.state} (written by ${write.function})`, reader.function)) {
          nextFrontier.add(reader.file);
        }
      }
    }

    for (const path of frontier) exploredPaths.add(path);
    frontier = new Set([...nextFrontier].filter((path) => !exploredPaths.has(path)));
  }

  const reachedPaths = new Set([...selectedPaths, ...additionalFiles.keys()]);

  // Detect unresolved cross-contract dependencies from external call edges
  for (const edge of callGraph.edges) {
    if (!reachedPaths.has(edge.caller.file)) continue;
    if (edge.type !== 'cross_contract' && edge.type !== 'external') continue;

    // Check if the callee resolves to a known file
    const calleeFile = findFileForFunction(edge.callee, callGraph, allRepoFiles);
    if (!calleeFile) {
      // Unresolved — extract interface info from the callee name
      const parts = edge.callee.split('.');
      const interfaceType = parts.length > 1 ? parts[0] : 'unknown';
      const funcName = parts.length > 1 ? parts[1] : edge.callee;

      unresolved.push({
        caller: { file: edge.caller.file, function: edge.caller.function },
        callExpression: edge.callee,
        interfaceType,
        binding: 'unknown', // Would need deeper AST analysis
        candidates: [],
        assumption: `External ${interfaceType}.${funcName}() can return arbitrary values between calls — treat return value as attacker-influenceable`,
      });
    }
  }

  return {
    ring: {
      ring: 3,
      files: Array.from(additionalFiles.entries()).map(([path, info]) => ({
        path,
        reason: Array.from(info.reasons).join('; '),
        functions: Array.from(info.functions),
      })),
    },
    dependencies,
    unresolved,
  };
}

// ─── Main Entry Point ───────────────────────────────────────────────────────

export type ContextSourceReadResult =
  | { ok: true; content: string; bytes: number }
  | { ok: false; reason: string; detail?: string };

export type ContextSourceReader = (
  path: string,
  maxBytes: number,
) => Promise<ContextSourceReadResult>;

/**
 * Expand context around selected files using SCALM 3-ring model.
 * Returns additional files to load and state dependency edges for hunter injection.
 */
export async function expandContext(
  selectedFiles: FileContent[],
  allRepoFiles: string[],
  readSource: ContextSourceReader,
  callGraph: CallGraph,
  chain: ChainType,
  options?: {
    maxAdditionalChars?: number;
    /** Per-file bound applied before bytes are materialized. Default 2 MiB. */
    maxAdditionalFileBytes?: number;
    maxRing3Depth?: number;
  },
): Promise<ExpandedContext> {
  const maxRing3Depth = options?.maxRing3Depth ?? 2;

  // Ring 1 is the selected files themselves — no expansion needed
  const ring1: ContextRing = {
    ring: 1,
    files: selectedFiles.map(f => ({
      path: f.path,
      reason: 'target file',
      functions: callGraph.functions
        .filter(fn => fn.file === f.path)
        .map(fn => fn.name),
    })),
  };

  // Ring 2: Direct call dependencies
  const ring2 = resolveDirectDependencies(selectedFiles, callGraph, allRepoFiles, chain);

  // Merge and deduplicate additional files across rings (Ring 2 has priority)
  const seen = new Set(selectedFiles.map(f => f.path));
  const additionalFiles: ExpandedContext['additionalFiles'] = [];
  const configuredCap = options?.maxAdditionalChars;
  const maxAdditionalChars = configuredCap === undefined
    ? Number.POSITIVE_INFINITY
    : Math.max(0, Math.floor(configuredCap));
  const configuredFileCap = options?.maxAdditionalFileBytes ?? 2 * 1024 * 1024;
  const maxAdditionalFileBytes = Math.max(0, Math.floor(configuredFileCap));
  if (!Number.isFinite(maxAdditionalChars) && maxAdditionalChars !== Number.POSITIVE_INFINITY) {
    throw new RangeError(`maxAdditionalChars must be non-negative, got ${configuredCap}`);
  }
  if (!Number.isFinite(maxAdditionalFileBytes)) {
    throw new RangeError(`maxAdditionalFileBytes must be finite and non-negative, got ${configuredFileCap}`);
  }
  let totalChars = 0;
  let truncated = false;

  const appendRingFiles = async (
    files: ContextRing['files'],
    ring: 2 | 3,
  ): Promise<FileContent[]> => {
    const materialized: FileContent[] = [];
    for (const file of files) {
      if (seen.has(file.path)) continue;
      seen.add(file.path);
      if (isRuntimeArtifactPath(file.path)) continue;
      const remainingChars = Number.isFinite(maxAdditionalChars)
        ? Math.max(0, maxAdditionalChars - totalChars)
        : maxAdditionalFileBytes;
      const readLimit = Math.min(maxAdditionalFileBytes, remainingChars);
      const sourceRead = await readSource(file.path, readLimit);
      if (!sourceRead.ok) {
        if (sourceRead.reason === 'too-large') truncated = true;
        continue;
      }
      const content = sourceRead.content;
      if (totalChars + content.length > maxAdditionalChars) {
        truncated = true;
        continue;
      }
      totalChars += content.length;
      additionalFiles.push({
        path: file.path,
        reason: file.reason,
        ring,
        relevantFunctions: file.functions,
        content,
        chars: content.length,
      });
      materialized.push({ path: file.path, content, chars: content.length });
    }
    return materialized;
  };

  const materializedRing2 = await appendRingFiles(ring2.files, 2);

  // Ring 2 can introduce functions/state accesses that were not present when
  // the caller built its primary-only deterministic graph. Recompute those
  // bytes locally and merge them with any wider caller-supplied graph before
  // following Ring-3 state dependencies.
  const ring2Graph = extractCallGraph([...selectedFiles, ...materializedRing2]);
  const expandedGraph = mergeCallGraphs(callGraph, ring2Graph);
  const { ring: ring3, dependencies, unresolved } = resolveStateDependencies(
    selectedFiles,
    expandedGraph,
    allRepoFiles,
    maxRing3Depth,
  );
  await appendRingFiles(ring3.files, 3);

  return {
    originalFiles: selectedFiles.map(f => f.path),
    rings: [ring1, ring2, ring3],
    additionalFiles,
    stateDependencies: dependencies,
    unresolvedDependencies: unresolved,
    totalChars,
    truncated,
  };
}

function mergeCallGraphs(left: CallGraph, right: CallGraph): CallGraph {
  const unique = <T>(values: T[], key: (value: T) => string): T[] => {
    const seen = new Set<string>();
    return values.filter((value) => {
      const id = key(value);
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    });
  };
  return {
    edges: unique(
      [...left.edges, ...right.edges],
      (edge) => `${edge.caller.file}\0${edge.caller.function}\0${edge.callee}\0${edge.type}`,
    ),
    stateAccesses: unique(
      [...left.stateAccesses, ...right.stateAccesses],
      (access) => `${access.file}\0${access.function}\0${access.line}\0${access.state}\0${access.accessType}`,
    ),
    functions: unique(
      [...left.functions, ...right.functions],
      (fn) => `${fn.file}\0${fn.name}\0${fn.startLine}\0${fn.endLine}`,
    ),
    guards: unique(
      [...left.guards, ...right.guards],
      (guard) => `${guard.file}\0${guard.function}\0${guard.line}\0${guard.condition}`,
    ),
  };
}
