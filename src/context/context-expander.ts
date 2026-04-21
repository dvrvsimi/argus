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

import type { CallGraph, StateAccess, FileContent } from './deterministic.js';
import type { ChainType } from '../types/index.js';
import { join, dirname, basename } from 'path';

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
    const solImportRe = /import\s+(?:{[^}]+}\s+from\s+)?["']([^"']+)["']/g;
    let m;
    while ((m = solImportRe.exec(content)) !== null) {
      imports.push(m[1]);
    }
    // Solidity inheritance: contract Foo is Bar, Baz {
    const inheritRe = /contract\s+\w+\s+is\s+([^{]+)\s*\{/g;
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
  const additionalFiles = new Map<string, { reasons: Set<string>; functions: Set<string> }>();

  // Helper to add a file with reason
  function addFile(path: string, reason: string, func?: string) {
    if (selectedPaths.has(path)) return; // already in scope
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
  _maxDepth: number = 2,
): { ring: ContextRing; dependencies: StateDependency[]; unresolved: UnresolvedDependency[] } {
  const selectedPaths = new Set(selectedFiles.map(f => f.path));
  const dependencies: StateDependency[] = [];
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

  function addFile(path: string, reason: string, func?: string) {
    if (selectedPaths.has(path)) return;
    if (!additionalFiles.has(path)) {
      additionalFiles.set(path, { reasons: new Set(), functions: new Set() });
    }
    const entry = additionalFiles.get(path)!;
    entry.reasons.add(reason);
    if (func) entry.functions.add(func);
  }

  // Collect state variables read/written by functions in selected files
  const scopedAccesses = callGraph.stateAccesses.filter(sa => selectedPaths.has(sa.file));

  // BACKWARD: For each state variable READ in scoped functions → find writers
  const scopedReads = scopedAccesses.filter(sa => sa.accessType === 'read');
  for (const read of scopedReads) {
    const varName = read.state.toLowerCase();
    const writers = writersByVar.get(varName) || [];

    for (const writer of writers) {
      // Skip self-references (same function writing what it reads)
      if (writer.file === read.file && writer.function === read.function) continue;

      dependencies.push({
        writer: { file: writer.file, function: writer.function },
        variable: read.state,
        reader: { file: read.file, function: read.function },
        writerIsExternal: isExternal(writer.function),
      });

      if (!selectedPaths.has(writer.file)) {
        addFile(writer.file, `writes ${read.state} (read by ${read.function})`, writer.function);
      }
    }
  }

  // FORWARD: For each state variable WRITTEN in scoped functions → find readers
  const scopedWrites = scopedAccesses.filter(sa => sa.accessType === 'write');
  for (const write of scopedWrites) {
    const varName = write.state.toLowerCase();
    const readers = readersByVar.get(varName) || [];

    for (const reader of readers) {
      if (reader.file === write.file && reader.function === write.function) continue;

      // Avoid duplicates (backward pass may have already found this)
      const exists = dependencies.some(d =>
        d.writer.file === write.file && d.writer.function === write.function &&
        d.reader.file === reader.file && d.reader.function === reader.function &&
        d.variable.toLowerCase() === varName
      );
      if (!exists) {
        dependencies.push({
          writer: { file: write.file, function: write.function },
          variable: write.state,
          reader: { file: reader.file, function: reader.function },
          writerIsExternal: isExternal(write.function),
        });
      }

      if (!selectedPaths.has(reader.file)) {
        addFile(reader.file, `reads ${write.state} (written by ${write.function})`, reader.function);
      }
    }
  }

  // Detect unresolved cross-contract dependencies from external call edges
  for (const edge of callGraph.edges) {
    if (!selectedPaths.has(edge.caller.file)) continue;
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

/**
 * Expand context around selected files using SCALM 3-ring model.
 * Returns additional files to load and state dependency edges for hunter injection.
 */
export async function expandContext(
  selectedFiles: FileContent[],
  allRepoFiles: string[],
  _repoPath: string,
  callGraph: CallGraph,
  chain: ChainType,
  options?: {
    maxAdditionalChars?: number;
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

  // Ring 3: State dependencies (backward/forward)
  const { ring: ring3, dependencies, unresolved } = resolveStateDependencies(
    selectedFiles,
    callGraph,
    allRepoFiles,
    maxRing3Depth,
  );

  // Merge and deduplicate additional files across rings (Ring 2 has priority)
  const seen = new Set(selectedFiles.map(f => f.path));
  const additionalFiles: ExpandedContext['additionalFiles'] = [];
  let totalChars = 0;
  let truncated = false;

  // Ring 2 files first (higher priority)
  for (const f of ring2.files) {
    if (seen.has(f.path)) continue;
    seen.add(f.path);
    additionalFiles.push({
      path: f.path,
      reason: f.reason,
      ring: 2,
      relevantFunctions: f.functions,
    });
  }

  // Ring 3 files
  for (const f of ring3.files) {
    if (seen.has(f.path)) continue;
    seen.add(f.path);
    additionalFiles.push({
      path: f.path,
      reason: f.reason,
      ring: 3,
      relevantFunctions: f.functions,
    });
  }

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
