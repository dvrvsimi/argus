/**
 * Layer 1 — Relational extraction.
 *
 * Produces a deterministic per-file `RelationalGraph` slice from Solidity
 * source. The default path is a regex/line-walker scanner (no native deps,
 * no Python required). An optional Slither overlay can be applied at the
 * REPO level (see `extractRepoCallGraph`) — Slither emits a DOT call-graph
 * that we parse for higher-quality call edges, which we then overlay on
 * top of the regex-derived call edges.
 *
 * History — the prior implementation tried to invoke
 *   `slither <file> --print function-summary --json -`
 * per file. That printer outputs ASCII tables, not the JSON shape the
 * parser assumed, so the Slither branch silently returned null in every
 * environment. Even with Slither installed and on PATH, no Slither data
 * ever reached the graph. The new design treats Slither as an OPTIONAL
 * OVERLAY for call edges only (the one thing the regex extractor is
 * weakest at) and runs it once at the repo root instead of per file —
 * Slither requires solc compilation context and per-file invocation
 * cannot resolve imports.
 *
 * Non-Solidity files are a no-op (Argus' relational layer is Solidity-only;
 * Rust/Vyper hunters still get the existing `callGraph` from
 * `deterministic.ts`). EVM is where cross-contract chain bugs live.
 */

import { spawn } from 'child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import type {
  RelationalEdge,
  RelationalGraph,
  RelationalNode,
} from '../types/index.js';

// ─── Public API ──────────────────────────────────────────────────────────────

export interface ExtractOptions {
  /** Absolute path to the repo root (used by Slither overlay only). */
  repoRoot: string;
  /** Force fallback regardless of any other settings (kept for compat with tests). */
  forceFallback?: boolean;
}

export interface ExtractResult {
  graph: RelationalGraph;
  extractor: 'fallback' | 'empty';
}

/**
 * Extract the per-file graph. Always uses the regex walker — the Slither
 * overlay (call edges) is applied separately at the repo level via
 * `extractRepoCallGraph` to avoid per-file solc invocation overhead.
 * Non-Solidity files return an empty graph (extractor='empty').
 */
export async function extractFileGraph(
  filePath: string,
  source: string,
  _options: ExtractOptions,
): Promise<ExtractResult> {
  if (!filePath.endsWith('.sol')) {
    return { graph: emptyGraph('empty'), extractor: 'empty' };
  }
  return { graph: fallbackExtract(filePath, source), extractor: 'fallback' };
}

/**
 * Extract per file and merge into a single graph. Convenience used by tests
 * (production code uses the cache-wrapping pipeline in
 * `relational-pipeline.ts` instead).
 */
export async function extractRepoGraph(
  files: Array<{ path: string; content: string }>,
  options: ExtractOptions,
): Promise<RelationalGraph> {
  const partials: Array<{ file: string; result: ExtractResult }> = [];
  for (const file of files) {
    const result = await extractFileGraph(file.path, file.content, options);
    partials.push({ file: file.path, result });
  }
  return mergeGraphs(
    partials.map((p) => p.result.graph),
    Object.fromEntries(
      partials
        .filter((p) => p.result.extractor !== 'empty')
        .map((p) => [p.file, 'fallback'] as const),
    ),
  );
}

// ─── Slither call-graph overlay (repo-level) ────────────────────────────────

export interface SlitherOverlayOptions {
  /** Absolute repo root to hand to Slither. */
  repoRoot: string;
  /** Override path to `slither` binary; defaults to PATH lookup. */
  slitherPath?: string;
  /** Timeout in ms for the Slither subprocess. Default 60s. */
  slitherTimeoutMs?: number;
}

export interface SlitherOverlayResult {
  /**
   * Per-source-file additional call edges. Keys are file paths (relative
   * to repoRoot when Slither resolves them). Values are extra edges to
   * merge into the per-file graph nodes already extracted by the regex.
   * Edges are keyed by source-side function NAME (not signature), because
   * Slither's DOT output drops signatures.
   */
  edges: Array<{
    fromContract: string;
    fromFunction: string;
    toContract: string;
    toFunction: string;
    /** 'external' when DOT marks the edge dashed (cross-contract). */
    callType: 'internal' | 'external';
  }>;
  /** True if Slither was invoked and at least one DOT file was parsed. */
  succeeded: boolean;
  /** Human-readable note for logging. */
  note: string;
}

/**
 * Run Slither once at the repo root and return additional cross-function
 * call edges. Slither writes one `.call-graph.dot` per contract to a temp
 * directory; we parse them and return the union of edges. Returns
 * `succeeded=false` (no edges) if Slither isn't on PATH or fails to compile.
 *
 * This is an OVERLAY — callers should treat the returned edges as enrichment
 * on top of the per-file regex graph, not as a replacement.
 */
export async function extractRepoCallGraph(
  options: SlitherOverlayOptions,
): Promise<SlitherOverlayResult> {
  const empty: SlitherOverlayResult = { edges: [], succeeded: false, note: '' };
  const exec = options.slitherPath ?? 'slither';
  const timeoutMs = options.slitherTimeoutMs ?? 60_000;

  if (!(await binaryExists(exec))) {
    return { ...empty, note: 'slither not on PATH' };
  }

  const outDir = mkdtempSync(join(tmpdir(), 'argus-slither-'));
  try {
    const args = [options.repoRoot, '--print', 'call-graph', '--disable-color'];
    const { code, stderr } = await runProcess(exec, args, options.repoRoot, timeoutMs);
    // Slither's call-graph printer writes files in CWD by default, not in -d.
    // We invoke with cwd=outDir so all .dot files land there. Re-run with the
    // correct cwd if the first invocation produced no DOT.
    const filesInOut = listDot(outDir);
    if (code !== 0 && filesInOut.length === 0) {
      return { ...empty, note: `slither exit ${code}: ${stderr.slice(0, 200)}` };
    }
    let dotFiles = filesInOut;
    if (dotFiles.length === 0) {
      // Some versions write to CWD of the invocation. Retry with cwd=outDir.
      const second = await runProcess(exec, args, outDir, timeoutMs);
      if (second.code !== 0 && listDot(outDir).length === 0) {
        return { ...empty, note: `slither produced no DOT (exit ${second.code})` };
      }
      dotFiles = listDot(outDir);
    }
    if (dotFiles.length === 0) {
      return { ...empty, note: 'slither produced no DOT files' };
    }
    const edges: SlitherOverlayResult['edges'] = [];
    for (const f of dotFiles) {
      const dot = readFileSync(f, 'utf-8');
      edges.push(...parseSlitherCallGraphDot(dot));
    }
    return {
      edges: dedupeOverlayEdges(edges),
      succeeded: true,
      note: `slither parsed ${dotFiles.length} dot file(s), ${edges.length} edges`,
    };
  } catch (err) {
    return { ...empty, note: `slither error: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    try {
      rmSync(outDir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

function listDot(dir: string): string[] {
  try {
    return readdirSync(dir)
      .filter((f) => f.endsWith('.dot'))
      .map((f) => join(dir, f))
      .sort();
  } catch {
    return [];
  }
}

function dedupeOverlayEdges(
  edges: SlitherOverlayResult['edges'],
): SlitherOverlayResult['edges'] {
  const seen = new Set<string>();
  const out: SlitherOverlayResult['edges'] = [];
  for (const e of edges) {
    const key = `${e.fromContract}.${e.fromFunction}>>${e.callType}>>${e.toContract}.${e.toFunction}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}

/**
 * Parse a Slither call-graph DOT file. The format is:
 *
 *   strict digraph {
 *     subgraph cluster_0_Solidity {
 *       label = "ContractName"
 *       "ContractName.funcA()" [...]
 *       "ContractName.funcA()" -> "ContractName.funcB()"
 *       "ContractName.funcA()" -> "OtherContract.foo()" [style=dashed]
 *     }
 *   }
 *
 * We extract only the edges. Dashed edges = cross-contract (external),
 * solid edges = internal (same contract). Returns edges keyed by contract
 * + function NAME (no signature — DOT doesn't include parameter types).
 */
export function parseSlitherCallGraphDot(dot: string): SlitherOverlayResult['edges'] {
  const edges: SlitherOverlayResult['edges'] = [];
  // Matches: "A.x" -> "B.y" optionally followed by [style=dashed]
  const edgeRe = /"([A-Za-z_][\w]*)\.([^"]+)"\s*->\s*"([A-Za-z_][\w]*)\.([^"]+)"\s*(\[[^\]]*\])?/g;
  let m: RegExpExecArray | null;
  while ((m = edgeRe.exec(dot)) !== null) {
    const [, srcContract, srcFunc, dstContract, dstFunc, attrs] = m;
    const isDashed = attrs ? /style\s*=\s*dashed/.test(attrs) : false;
    edges.push({
      fromContract: srcContract,
      fromFunction: stripSignature(srcFunc),
      toContract: dstContract,
      toFunction: stripSignature(dstFunc),
      callType: isDashed || srcContract !== dstContract ? 'external' : 'internal',
    });
  }
  return edges;
}

function stripSignature(funcName: string): string {
  // "func(uint256,address)" → "func"
  const parenIdx = funcName.indexOf('(');
  return parenIdx >= 0 ? funcName.slice(0, parenIdx) : funcName;
}

/**
 * Merge Slither overlay edges into a repo-level graph. Matches Slither's
 * (contract, function-name) tuples against `RelationalNode` entries by the
 * same tuple. Edges that don't resolve on the source side are dropped
 * (Slither saw a function the regex didn't extract — typically inherited).
 * Edges that don't resolve on the destination side are still added with
 * the qualified `Contract.function` string as the target — same shape as
 * regex-derived external calls.
 */
export function applySlitherOverlay(
  graph: RelationalGraph,
  overlay: SlitherOverlayResult,
): { added: number; skipped: number } {
  if (!overlay.succeeded || overlay.edges.length === 0) {
    return { added: 0, skipped: 0 };
  }
  // Build (contract, function-name) → node id index.
  const byTuple = new Map<string, RelationalNode>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    byTuple.set(`${node.contract}::${node.name}`, node);
  }
  let added = 0;
  let skipped = 0;
  const existingKeys = new Set<string>();
  for (const e of graph.edges) {
    if (e.kind === 'calls') {
      existingKeys.add(`${e.from}>>${e.callType ?? 'internal'}>>${e.to}`);
    }
  }
  for (const oe of overlay.edges) {
    const srcKey = `${oe.fromContract}::${oe.fromFunction}`;
    const srcNode = byTuple.get(srcKey);
    if (!srcNode) {
      skipped++;
      continue;
    }
    const dstNode = byTuple.get(`${oe.toContract}::${oe.toFunction}`);
    const to = dstNode ? dstNode.id : `${oe.toContract}.${oe.toFunction}`;
    const key = `${srcNode.id}>>${oe.callType}>>${to}`;
    if (existingKeys.has(key)) {
      skipped++;
      continue;
    }
    existingKeys.add(key);
    graph.edges.push({ from: srcNode.id, to, kind: 'calls', callType: oe.callType });
    if (!srcNode.calls?.includes(to)) {
      srcNode.calls = [...(srcNode.calls ?? []), to];
    }
    added++;
  }
  return { added, skipped };
}

// ─── Subprocess helpers ─────────────────────────────────────────────────────

async function binaryExists(name: string): Promise<boolean> {
  try {
    const { code } = await runProcess(name, ['--version'], process.cwd(), 3_000);
    return code === 0;
  } catch {
    return false;
  }
}

interface ProcessResult {
  stdout: string;
  stderr: string;
  code: number | null;
}

function runProcess(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs: number,
): Promise<ProcessResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, env: process.env });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`process ${cmd} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, code });
    });
  });
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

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

/** Merge per-file graphs into a single graph. Deterministic node id keying. */
export function mergeGraphs(
  graphs: RelationalGraph[],
  fileExtractors?: Record<string, 'slither' | 'fallback'>,
): RelationalGraph {
  const merged = emptyGraph('merged');
  for (const g of graphs) {
    for (const [id, node] of g.nodes) {
      const existing = merged.nodes.get(id);
      if (!existing) {
        merged.nodes.set(id, node);
        continue;
      }
      merged.nodes.set(id, mergeNode(existing, node));
    }
    merged.edges.push(...g.edges);
    if (g.roleMap) merged.roleMap!.push(...g.roleMap);
    if (g.stateMachines) merged.stateMachines!.push(...g.stateMachines);
  }
  if (fileExtractors) merged.fileExtractors = fileExtractors;
  merged.edges = dedupeEdges(merged.edges);
  return merged;
}

function mergeNode(a: RelationalNode, b: RelationalNode): RelationalNode {
  // Temporal ordering merge: prefer the longer log (per-frame parse already
  // produces a single canonical order; this only matters when both inputs
  // had a full parse, which happens on test-driven duplicate-extract paths).
  const aTemporal = a.temporalOrdering ?? [];
  const bTemporal = b.temporalOrdering ?? [];
  const temporal = aTemporal.length >= bTemporal.length ? aTemporal : bTemporal;
  return {
    ...a,
    ...b,
    modifiers: dedupStr([...(a.modifiers ?? []), ...(b.modifiers ?? [])]),
    roles: dedupStr([...(a.roles ?? []), ...(b.roles ?? [])]),
    reads: dedupStr([...(a.reads ?? []), ...(b.reads ?? [])]),
    writes: dedupStr([...(a.writes ?? []), ...(b.writes ?? [])]),
    calls: dedupStr([...(a.calls ?? []), ...(b.calls ?? [])]),
    inherits: dedupStr([...(a.inherits ?? []), ...(b.inherits ?? [])]),
    arithmeticOps: Math.max(a.arithmeticOps ?? 0, b.arithmeticOps ?? 0),
    hasLowLevelCall: Boolean(a.hasLowLevelCall || b.hasLowLevelCall),
    requires: dedupStr([...(a.requires ?? []), ...(b.requires ?? [])]).sort(),
    temporalOrdering: temporal,
  };
}

function dedupStr(items: string[]): string[] {
  return [...new Set(items)];
}

function dedupeEdges(edges: RelationalEdge[]): RelationalEdge[] {
  const seen = new Set<string>();
  const out: RelationalEdge[] = [];
  for (const e of edges) {
    const key = `${e.from}>>${e.kind}:${e.callType ?? ''}>>${e.to}@${e.line ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}

function extractRolesFromModifiers(modifiers: string[]): string[] {
  const roles: string[] = [];
  for (const m of modifiers) {
    const match = m.match(/onlyRole\s*\(\s*([^)]+)\s*\)/i);
    if (match) roles.push(match[1].trim());
    else if (/^only[A-Z]/.test(m)) roles.push(m);
  }
  return dedupStr(roles);
}

// ─── Fallback regex/line-walker extractor ────────────────────────────────────

/**
 * Solidity-only fallback extractor. Walks lines and a tracked contract stack
 * to produce functions, modifiers, and edges. Conservative — emits an edge
 * only when it sees a clearly resolved callee (`name(…)` inside a function
 * body). Tracks `Type storage name = expr;` local pointers so that writes
 * through the pointer are attributed back to the underlying storage slot
 * — this matters for F1-class bugs where the buggy pattern is a memory or
 * storage snapshot used after the underlying state mutated.
 */
export function fallbackExtract(filePath: string, source: string): RelationalGraph {
  const graph = emptyGraph('fallback');
  const lines = source.split('\n');
  // Strip block comments globally up-front; line comments are stripped per-line.
  const cleanedLines = stripBlockComments(source).split('\n');

  type ContractFrame = {
    name: string;
    kind: 'contract' | 'library' | 'interface';
    inherits: string[];
    startBraceDepth: number;
    bodyDepth: number;
    /**
     * Whether we've seen the contract's opening `{` yet. Required because the
     * inheritance list can span multiple lines BEFORE the `{` (e.g.,
     * `contract X is\n  A,\n  B\n{`), and the pop check
     * `braceDepth <= startBraceDepth` would otherwise fire on the inheritance
     * lines and silently drop all functions inside the contract.
     */
    bodyOpened: boolean;
  };
  const contractStack: ContractFrame[] = [];
  const contractNodes = new Map<string, RelationalNode>();
  let braceDepth = 0;

  type FunctionFrame = {
    node: RelationalNode;
    startBraceDepth: number;
    bodyLines: string[];
    headerLine: number;
    /**
     * Last line index that's still part of the function HEADER (the line
     * containing `{`). Body parsing skips lines ≤ this — they're parameter
     * lists, returns clauses, modifier chains, etc. — none of which should
     * be treated as function-body content for read/write/call detection.
     */
    headerEndLineIdx: number;
    /**
     * Mirrors `ContractFrame.bodyOpened`. For multi-line function declarations
     * (`function f(\n  type arg,\n  ...\n) external {`), the `{` lands on a
     * LATER line than `function f(`. Without this flag, the pop check
     * `braceDepth < startBraceDepth` fires on the intervening parameter lines
     * and silently drops body parsing.
     */
    bodyOpened: boolean;
    /** Resolved storage-pointer locals: localName → resolvedStorageSlotName. */
    storagePointers: Map<string, string>;
    /**
     * Names of locals declared as `<Type> memory <name>` (or `calldata`)
     * inside the body. When such a local is passed positionally to another
     * function call, we emit a `passes-memory` edge — this is what surfaces
     * stale-snapshot bugs where a mutation between the snapshot and a
     * subsequent call is silently dropped.
     */
    memoryLocals: Set<string>;
    /** All locals (params + body declarations); see BodyParseFrame.locals. */
    locals: Set<string>;
    /** Function-scoped state for the interface-only check inside `parseBodyLineForCallsAndState`. */
    contractKind: 'contract' | 'library' | 'interface';
    /** Number of `passes-memory` edges already emitted for this function (cap = 8). */
    passesMemoryCount: number;
  };
  const functionStack: FunctionFrame[] = [];
  // Per-contract: state variable names declared at contract scope.
  const stateVarsByContract = new Map<string, Set<string>>();
  // File-wide union of every state-var declared anywhere in the file.
  // Passed to parseBodyLineForCallsAndState so that a function in Derived
  // writing a state var declared in Base (or any other contract in the
  // same file) gets its write attributed. The contract-specific
  // attribution then happens in augmentStateMachines, which walks the
  // inheritance closure.
  const allStateVarsInFile = new Set<string>();

  function topContract(): ContractFrame | null {
    return contractStack.length > 0 ? contractStack[contractStack.length - 1] : null;
  }

  for (let i = 0; i < cleanedLines.length; i++) {
    const rawLine = lines[i] ?? '';
    const line = stripLineComment(cleanedLines[i]);
    const lineNum = i + 1;

    const contractMatch = line.match(
      /\b(contract|library|interface)\s+([A-Z][A-Za-z0-9_]*)\b(?:\s+is\s+([^\{]+))?/,
    );
    if (contractMatch && !inFunctionBody(functionStack)) {
      const [, kind, name, baseList] = contractMatch;
      const inherits = baseList
        ? baseList
            .split(',')
            .map((b) => b.trim().replace(/\(.*\)$/, '').trim())
            .filter(Boolean)
        : [];
      const frame: ContractFrame = {
        name,
        kind: kind as ContractFrame['kind'],
        inherits,
        startBraceDepth: braceDepth,
        bodyDepth: 0,
        // bodyOpened flips to true once we see the contract's `{`. The pop
        // check below ignores frames where bodyOpened is false so a
        // multi-line inheritance list doesn't accidentally pop the frame.
        bodyOpened: line.includes('{'),
      };
      contractStack.push(frame);
      const id = `${filePath}::${name}`;
      const node: RelationalNode = {
        id,
        file: filePath,
        contract: name,
        name,
        kind: 'contract',
        line: lineNum,
        inherits,
      };
      contractNodes.set(id, node);
      graph.nodes.set(id, node);
      if (!stateVarsByContract.has(name)) stateVarsByContract.set(name, new Set());
      for (const base of inherits) {
        graph.edges.push({ from: id, to: `${filePath}::${base}`, kind: 'inherits' });
      }
    }

    // Function declaration trigger: `function NAME(` on this line (param list
    // may span multiple lines, and parameter types may contain nested parens
    // like `mapping(address => uint256)`). Use a balanced-paren walker.
    const funcStartMatch = line.match(/\bfunction\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
    if (funcStartMatch && contractStack.length > 0 && !inFunctionBody(functionStack)) {
      const fname = funcStartMatch[1];
      const openParenAbs = funcStartMatch.index! + funcStartMatch[0].length - 1;
      const parsed = parseDeclarationFromOpenParen(cleanedLines, i, openParenAbs);
      if (parsed) {
        const { paramList, headerEndIdx, fullHeader } = parsed;
        const owner = topContract()!;
        const sigParams = parseParamTypes(paramList);
        const signature = `${fname}(${sigParams.join(',')})`;
        const id = `${filePath}::${owner.name}::${signature}`;
        const visibility: RelationalNode['visibility'] = /\bpublic\b/.test(fullHeader)
          ? 'public'
          : /\bexternal\b/.test(fullHeader)
            ? 'external'
            : /\bprivate\b/.test(fullHeader)
              ? 'private'
              : 'internal';
        const mutability = /\bview\b/.test(fullHeader)
          ? 'view'
          : /\bpure\b/.test(fullHeader)
            ? 'pure'
            : /\bpayable\b/.test(fullHeader)
              ? 'payable'
              : undefined;
        const modifiers = extractModifiers(fullHeader);
        const node: RelationalNode = {
          id,
          file: filePath,
          contract: owner.name,
          name: fname,
          kind: 'function',
          line: lineNum,
          signature,
          visibility,
          mutability,
          modifiers,
          roles: extractRolesFromModifiers(modifiers),
          reads: [],
          writes: [],
          calls: [],
          arithmeticOps: 0,
          hasLowLevelCall: false,
          requires: [],
          temporalOrdering: [],
        };
        graph.nodes.set(id, node);
        for (const m of modifiers) {
          graph.edges.push({ from: id, to: m, kind: 'modifies' });
        }
        // Pre-seed parameter classification — three buckets:
        //   - storage params (`mapping(...) storage _allocations`) → seed
        //     `storagePointers` self-pointing. These ARE protocol storage
        //     slots (passed by reference); writes through them must be
        //     attributed as state writes. They MUST NOT land in `locals` or
        //     the looksLikeState suppression strips real signal (regression
        //     2026-05-31: presentPOI dropped from rank 20 → 178 because
        //     `_allocations` was suppressed as a local).
        //   - memory/calldata params (`State memory snap`) → seed
        //     `memoryLocals` + `locals`. These ARE locals — passing them to
        //     a callee emits a `passes-memory` edge.
        //   - value-type params (address, uint, bool, etc.) → seed `locals`
        //     only. Suppresses looksLikeState false-positives on
        //     `_lowercase` value-type params.
        const seededMemoryLocals = new Set<string>();
        const seededLocals = new Set<string>();
        const seededStoragePointers = new Map<string, string>();
        for (const param of splitParamsAtDepth0(paramList)) {
          const storageMatch = param.match(
            /\bstorage\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/,
          );
          if (storageMatch) {
            // Storage param: name resolves to itself (it IS the slot).
            seededStoragePointers.set(storageMatch[1], storageMatch[1]);
            continue;
          }
          const memMatch = param.match(
            /\b(?:memory|calldata)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/,
          );
          if (memMatch) seededMemoryLocals.add(memMatch[1]);
          // Last identifier on the param spec is the parameter name.
          const nameMatch = param.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*$/);
          if (nameMatch) seededLocals.add(nameMatch[1]);
        }
        // Find the opening brace AFTER the header. If the header ends with
        // `;` it's an interface/abstract declaration — no body frame.
        const openBraceLineIdx = findOpenBraceAfter(cleanedLines, headerEndIdx);
        if (openBraceLineIdx >= 0) {
          const frame: FunctionFrame = {
            node,
            startBraceDepth: braceDepth + 1,
            bodyLines: [],
            headerLine: lineNum,
            headerEndLineIdx: openBraceLineIdx,
            // True when the function decl + `{` are all on this line (single-
            // line function); false when `{` is on a later line. Pop check
            // ignores frames where bodyOpened is false.
            bodyOpened: openBraceLineIdx === i,
            storagePointers: seededStoragePointers,
            memoryLocals: seededMemoryLocals,
            locals: seededLocals,
            contractKind: owner.kind,
            passesMemoryCount: 0,
          };
          functionStack.push(frame);
        }
      }
    }

    const modMatch = line.match(/\bmodifier\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(?([^)]*)\)?/);
    if (modMatch && contractStack.length > 0) {
      const [, mname] = modMatch;
      const owner = topContract()!;
      const id = `${filePath}::${owner.name}::modifier::${mname}`;
      graph.nodes.set(id, {
        id,
        file: filePath,
        contract: owner.name,
        name: mname,
        kind: 'modifier',
        line: lineNum,
      });
    }

    const evtMatch = line.match(/\bevent\s+([A-Z][A-Za-z0-9_]*)\s*\(/);
    if (evtMatch && contractStack.length > 0) {
      const [, ename] = evtMatch;
      const owner = topContract()!;
      const id = `${filePath}::${owner.name}::event::${ename}`;
      graph.nodes.set(id, {
        id,
        file: filePath,
        contract: owner.name,
        name: ename,
        kind: 'event',
        line: lineNum,
      });
    }

    if (contractStack.length > 0 && functionStack.length === 0) {
      // Match a state-var declaration at contract scope. Tries the mapping
      // form first (visibility may appear INSIDE the type alternative for
      // `mapping(...) public name`), then falls back to the primitive-type
      // form. Both alternatives end with `\s+name\s*[=;]`.
      const varMatch =
        line.match(
          /^\s*mapping\s*\([^\)]+\)\s*(?:public|private|internal|immutable|constant)?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*[=;]/,
        ) ??
        line.match(
          /^\s*(?:uint\d*|int\d*|address(?:\s+payable)?|bool|bytes\d*|string|[A-Z][A-Za-z0-9_]*(?:\[\])?)\s+(?:public|private|internal|immutable|constant\s+)*\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*[=;]/,
        );
      if (varMatch) {
        const [, vname] = varMatch;
        const owner = topContract()!;
        const id = `${filePath}::${owner.name}::var::${vname}`;
        if (!graph.nodes.has(id)) {
          graph.nodes.set(id, {
            id,
            file: filePath,
            contract: owner.name,
            name: vname,
            kind: 'variable',
            line: lineNum,
          });
        }
        stateVarsByContract.get(owner.name)?.add(vname);
        allStateVarsInFile.add(vname);
      }
    }

    const activeFrame =
      functionStack.length > 0 ? functionStack[functionStack.length - 1] : null;
    if (activeFrame) {
      // Determine the body-content slice for THIS line:
      //   - i > headerEndLineIdx → strictly past opening brace, whole line is body.
      //   - i === headerEndLineIdx → same line as `{`; body starts after the brace
      //     (handles single-line functions: `function foo() external { body; }`).
      //   - i < headerEndLineIdx → header line (params/returns/modifiers) — skip.
      let bodyContent: string | null = null;
      if (i > activeFrame.headerEndLineIdx) {
        bodyContent = line;
      } else if (i === activeFrame.headerEndLineIdx) {
        const braceIdx = line.indexOf('{');
        if (braceIdx >= 0) bodyContent = line.slice(braceIdx + 1);
      }
      if (bodyContent !== null && bodyContent.trim().length > 0) {
        activeFrame.bodyLines.push(rawLine);
        // Use file-wide union so inherited-state writes (Derived writes
        // Base's `balances`) are captured. Inheritance-aware contract
        // attribution happens in augmentStateMachines.
        parseBodyLineForCallsAndState(bodyContent, lineNum, activeFrame, graph, allStateVarsInFile);
      }
    }

    const openCount = countBracesInLine(line, 'open');
    const closeCount = countBracesInLine(line, 'close');
    braceDepth += openCount - closeCount;

    // Flip bodyOpened on the top contract / function frame the first time we
    // see any `{` after the declaration. Required for multi-line headers
    // (inheritance lists, multi-line parameter lists) — without this, the
    // pop checks below would fire prematurely and silently drop everything.
    if (openCount > 0 && contractStack.length > 0) {
      const top = contractStack[contractStack.length - 1];
      if (!top.bodyOpened) top.bodyOpened = true;
    }
    if (openCount > 0 && functionStack.length > 0) {
      const top = functionStack[functionStack.length - 1];
      if (!top.bodyOpened) top.bodyOpened = true;
    }

    while (
      functionStack.length > 0 &&
      functionStack[functionStack.length - 1].bodyOpened &&
      braceDepth < functionStack[functionStack.length - 1].startBraceDepth
    ) {
      functionStack.pop();
    }
    while (
      contractStack.length > 0 &&
      contractStack[contractStack.length - 1].bodyOpened &&
      braceDepth <= contractStack[contractStack.length - 1].startBraceDepth
    ) {
      contractStack.pop();
    }
  }

  return graph;
}

function stripBlockComments(source: string): string {
  // Replace each block comment with whitespace of the same length so line
  // numbers and column offsets are preserved.
  return source.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, ' '),
  );
}

function stripLineComment(line: string): string {
  const idx = line.indexOf('//');
  if (idx < 0) return line;
  return line.slice(0, idx);
}

function parseParamTypes(paramList: string): string[] {
  if (!paramList.trim()) return [];
  // Split on commas only at paren-depth 0, so `mapping(a => b)` and tuple
  // types stay intact.
  const parts: string[] = [];
  let buf = '';
  let depth = 0;
  for (let i = 0; i < paramList.length; i++) {
    const ch = paramList[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      if (buf.trim()) parts.push(buf.trim());
      buf = '';
      continue;
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts.map((part) => {
    // Strip data-location keywords.
    let t = part.replace(/\b(memory|calldata|storage)\b/g, ' ').trim();
    // For nested types like `mapping(address => uint256)` keep the leading
    // keyword `mapping` plus a normalized inner skeleton.
    if (t.startsWith('mapping')) return 'mapping';
    // For tuple `(...)`, normalize to `tuple`.
    if (t.startsWith('(')) return 'tuple';
    // Otherwise take the first whitespace-separated token (the type).
    const tok = t.split(/\s+/)[0];
    return tok.replace(/\[\]$/, '[]');
  });
}

/**
 * Parse a function declaration starting at `startLineIdx` with the opening
 * paren at character offset `openParenAbs` on that line. Walks forward
 * across lines counting balanced parens (handles `mapping(a => b)` and
 * multi-line param lists). Returns the param list (between the outer
 * parens), the line index where the header ends (`)` line), and the full
 * header text (joined across all spanned lines).
 *
 * Returns null when no matching close paren is found within 32 lines —
 * conservative guard against runaway scans.
 */
function parseDeclarationFromOpenParen(
  lines: string[],
  startLineIdx: number,
  openParenAbs: number,
): { paramList: string; headerEndIdx: number; fullHeader: string } | null {
  let depth = 0;
  let started = false;
  let paramBuf = '';
  let endLineIdx = -1;
  let endCol = -1;
  const maxLines = Math.min(startLineIdx + 32, lines.length);
  for (let li = startLineIdx; li < maxLines; li++) {
    const line = lines[li];
    const fromCol = li === startLineIdx ? openParenAbs : 0;
    for (let c = fromCol; c < line.length; c++) {
      const ch = line[c];
      if (ch === '(') {
        depth++;
        if (!started) {
          started = true;
          continue; // skip the outer `(` from paramBuf
        }
      } else if (ch === ')') {
        depth--;
        if (depth === 0) {
          endLineIdx = li;
          endCol = c;
          break;
        }
      }
      if (started) paramBuf += ch;
    }
    if (endLineIdx >= 0) break;
    if (started) paramBuf += ' '; // preserve token separation across lines
  }
  if (endLineIdx < 0) return null;
  // Collect everything from start line through the line containing `)` (and
  // some trailing lines for visibility / modifiers / returns / opening brace).
  const headerLines: string[] = [];
  for (let li = startLineIdx; li <= endLineIdx; li++) {
    headerLines.push(stripLineComment(lines[li]));
  }
  // Tail: capture lines after `)` up to `{` or `;` for modifier chain etc.
  let tailEnd = endLineIdx;
  for (let li = endLineIdx; li < Math.min(endLineIdx + 8, lines.length); li++) {
    const l = stripLineComment(lines[li]);
    tailEnd = li;
    if (l.includes('{') || l.includes(';')) break;
  }
  // Append tail lines (skip the part of the `)` line we already have).
  for (let li = endLineIdx + 1; li <= tailEnd; li++) {
    headerLines.push(stripLineComment(lines[li]));
  }
  // Trim trailing paramBuf whitespace.
  void endCol;
  return {
    paramList: paramBuf.trim(),
    headerEndIdx: tailEnd,
    fullHeader: headerLines.join(' '),
  };
}

function extractModifiers(header: string): string[] {
  const reserved = new Set([
    'public',
    'external',
    'internal',
    'private',
    'view',
    'pure',
    'payable',
    'virtual',
    'override',
    'returns',
    'function',
    'modifier',
    'memory',
    'calldata',
    'storage',
  ]);
  const mods: string[] = [];
  // Strip the function-signature parens, then strip any `returns (...)`
  // clause (its parenthesized return-type list is NOT a modifier chain).
  // Then strip body / trailing semicolon.
  let trail = stripFirstParenGroup(header)
    .replace(/\{[\s\S]*$/, '')
    .replace(/;\s*$/, '');
  // Strip `returns (...)` — find the keyword, then balanced-paren remove
  // its argument list.
  const returnsIdx = trail.search(/\breturns\b/);
  if (returnsIdx >= 0) {
    const openIdx = trail.indexOf('(', returnsIdx);
    if (openIdx >= 0) {
      const closeIdx = findMatchingParen(trail, openIdx);
      if (closeIdx > openIdx) {
        trail = trail.slice(0, returnsIdx) + trail.slice(closeIdx + 1);
      }
    }
  }
  // Modifiers may also have arg lists (`onlyRole(POI_ROLE)`), so we read
  // identifier + optional balanced parens.
  let i = 0;
  while (i < trail.length) {
    const ch = trail[i];
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < trail.length && /[A-Za-z0-9_]/.test(trail[j])) j++;
      const name = trail.slice(i, j);
      let args = '';
      if (trail[j] === '(') {
        const close = findMatchingParen(trail, j);
        if (close > 0) {
          args = trail.slice(j, close + 1);
          j = close + 1;
        }
      }
      if (!reserved.has(name)) {
        mods.push(args ? `${name}${args}` : name);
      }
      i = j;
      continue;
    }
    i++;
  }
  return dedupStr(mods);
}

function stripFirstParenGroup(s: string): string {
  const open = s.indexOf('(');
  if (open < 0) return s;
  const close = findMatchingParen(s, open);
  return close < 0 ? s : s.slice(close + 1);
}

function findMatchingParen(s: string, openIdx: number): number {
  if (s[openIdx] !== '(') return -1;
  let depth = 0;
  for (let i = openIdx; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findOpenBraceAfter(lines: string[], start: number): number {
  for (let i = start; i < Math.min(start + 12, lines.length); i++) {
    if (lines[i].includes('{')) return i;
    if (lines[i].includes(';')) return -1;
  }
  return -1;
}

function countBracesInLine(line: string, which: 'open' | 'close'): number {
  const ch = which === 'open' ? '{' : '}';
  let n = 0;
  for (let i = 0; i < line.length; i++) if (line[i] === ch) n++;
  return n;
}

function inFunctionBody(stack: { node: RelationalNode }[]): boolean {
  return stack.length > 0;
}

interface BodyParseFrame {
  node: RelationalNode;
  storagePointers: Map<string, string>;
  memoryLocals: Set<string>;
  /**
   * All identifiers declared as function parameters or function-local
   * variables. Used to suppress the `looksLikeState` heuristic when a
   * name with a state-y prefix (`_lowercase`, `s_*`) is actually a local
   * — without this, every `_temp`, `_idx`, `_cached` triggers a false
   * write/read attribution and pollutes the per-function metadata.
   */
  locals: Set<string>;
  contractKind: 'contract' | 'library' | 'interface';
  passesMemoryCount: number;
}

function parseBodyLineForCallsAndState(
  line: string,
  lineNum: number,
  frame: BodyParseFrame,
  graph: RelationalGraph,
  stateVars: Set<string>,
): void {
  const node = frame.node;
  if (!node.temporalOrdering) node.temporalOrdering = [];
  if (!node.requires) node.requires = [];

  // Arithmetic-density counter — count REAL operator occurrences, not raw
  // characters. We strip:
  //   - `**` (exponent)         → 1 op
  //   - `++` / `--`             → 1 op each
  //   - `+=` / `-=` / `*=` etc  → 1 op each
  //   - then count remaining single `+`, `-`, `*`, `/`, `%`
  // Multi-char tokens are consumed first to avoid double-counting.
  let scratch = line;
  let arith = 0;
  // Two-char compound assignments.
  scratch = scratch.replace(/(\*\*|\+\+|--|\+=|-=|\*=|\/=|%=)/g, () => {
    arith += 1;
    return ' ';
  });
  // Remaining single-char operators.
  arith += (scratch.match(/[+\-*/%]/g) ?? []).length;
  node.arithmeticOps = (node.arithmeticOps ?? 0) + arith;

  if (/\.(call|delegatecall|staticcall)\s*[\(\{]/.test(line)) {
    node.hasLowLevelCall = true;
  }

  // Track local storage pointers: `Type storage name = expr;`. We map
  // `name → resolvedSlot` where resolvedSlot is best-effort the identifier
  // root used on the RHS (e.g., `allocations[id]` → `allocations`).
  const storagePtrMatch = line.match(
    /^\s*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?\s+storage\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/,
  );
  if (storagePtrMatch) {
    const [, localName, rhs] = storagePtrMatch;
    // Pull the leading identifier off the RHS.
    const rootMatch = rhs.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)/);
    if (rootMatch) frame.storagePointers.set(localName, rootMatch[1]);
  }

  // Track local memory/calldata variables: `<Type> memory <name>` or
  // `<Type> calldata <name>`, with or without an initializer. The Type may
  // contain a dot (`SomeLib.Foo memory snap`). Used by the passes-memory
  // edge detection below.
  for (const m of line.matchAll(
    /\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?\s+(?:memory|calldata)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[=;,)]/g,
  )) {
    frame.memoryLocals.add(m[1]);
    frame.locals.add(m[1]);
  }

  // Track plain value-type / user-defined locals: `<Type> <name> = …;` or
  // `<Type> <name>;`. Used to suppress `looksLikeState` false-positives on
  // `_lowercase` / `s_*` identifiers that happen to be locals (e.g. `_temp`,
  // `s_count`). Type may be a primitive (`uint256`), array (`uint256[]`),
  // mapping (`mapping(a => b)`), or a PascalCase user-defined type.
  // Storage-pointer locals are tracked separately above; we still add their
  // name here so they're in the locals set.
  const localDeclRe =
    /^\s*(?:mapping\s*\([^\)]+\)|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?(?:\[\])?)\s+(?:memory|calldata|storage\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)/;
  const declMatch = line.match(localDeclRe);
  if (declMatch) {
    const name = declMatch[1];
    // Filter Solidity keywords that the regex might capture (`return`, `if`, …).
    if (!RESERVED_FUNCTION_TOKENS.has(name)) {
      frame.locals.add(name);
    }
  }

  // B6 — requires/preconditions extraction. Skip for interface-only files
  // (interfaces only declare signatures; any `require` there is a misread).
  if (frame.contractKind !== 'interface') {
    extractRequires(line, node);
  }

  // Cross-contract or external method calls: `Identifier.method(` after
  // rewriting `IFoo(addr)` casts to `IFoo`. We DON'T treat the cast itself
  // as a bare internal call (that produced phantom edges previously).
  const normalized = line.replace(
    /([A-Z][A-Za-z0-9_]*)\([^)]*\)\.([A-Za-z_][A-Za-z0-9_]*)/g,
    '$1.$2',
  );
  for (const m of normalized.matchAll(/([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
    const [, target, method] = m;
    const callType =
      method === 'call'
        ? 'external'
        : method === 'delegatecall'
          ? 'delegatecall'
          : method === 'staticcall'
            ? 'staticcall'
            : 'external';
    const callee = `${target}.${method}`;
    if (!node.calls!.includes(callee)) node.calls!.push(callee);
    graph.edges.push({ from: node.id, to: callee, kind: 'calls', callType, line: lineNum });
    pushTemporal(node, { kind: 'call', target: callee, line: lineNum });
    maybeEmitPassesMemory(normalized, m.index ?? 0, callee, frame, graph, lineNum);
  }

  // Bare internal calls: `methodName(` not preceded by `.`. We additionally
  // skip:
  //   - reserved language tokens / cheatcodes (RESERVED_FUNCTION_TOKENS)
  //   - capitalized identifiers that ARE NOT in any contract's function set
  //     (likely interface casts: `IERC20(token)` → IERC20 isn't a function)
  // The cast filter is heuristic: we don't see the full type registry, so
  // we conservatively drop bare calls where the identifier starts with an
  // uppercase letter AND the next character after the `(...)` is `.`
  // (i.e., the pattern is `IFoo(x).bar`). The earlier `normalized` rewrite
  // strips that pattern so the residual capitalized-identifier+`(` here is
  // either a real free function (rare) or a stray cast — drop it.
  for (const m of line.matchAll(/(?<![.\w])([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)) {
    const fname = m[1];
    if (RESERVED_FUNCTION_TOKENS.has(fname)) continue;
    // Heuristic cast filter: capitalized leading char + likely-a-type spelling.
    if (/^[A-Z]/.test(fname) && !KNOWN_CAPITALIZED_FREE_FUNCTIONS.has(fname)) continue;
    if (!node.calls!.includes(fname)) node.calls!.push(fname);
    graph.edges.push({ from: node.id, to: fname, kind: 'calls', callType: 'internal', line: lineNum });
    pushTemporal(node, { kind: 'call', target: fname, line: lineNum });
    maybeEmitPassesMemory(line, m.index ?? 0, fname, frame, graph, lineNum);
  }

  // State writes — including writes through storage pointers (F1 class).
  //   `name = ...`              → simple write
  //   `name[k] = ...`           → mapping/array write to `name`
  //   `name.field = ...`        → struct-field write; attribute to `name` (or
  //                               the pointed-to slot if `name` is a storage ptr)
  //   `ptr.field = ...` / `ptr[k] = ...` where `ptr ∈ storagePointers` →
  //                               attribute to the underlying slot
  const writeMatch = line.match(
    /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]|\.[A-Za-z_][A-Za-z0-9_]*)*\s*(?:[+\-*/%|&^]|<<|>>)?=(?!=)/,
  );
  let writtenBase: string | undefined;
  if (writeMatch) {
    const base = writeMatch[1];
    const resolved = frame.storagePointers.get(base) ?? base;
    writtenBase = resolved;
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      if (!node.writes!.includes(resolved)) node.writes!.push(resolved);
      graph.edges.push({ from: node.id, to: resolved, kind: 'writes', line: lineNum });
      pushTemporal(node, { kind: 'write', target: resolved, line: lineNum });
    }
  }

  // Reads — identifiers used in the line that match the contract's state-var
  // set (preferred) or fall back to the heuristic `looksLikeState`. Skip the
  // already-counted write base to avoid double-counting `x = x + 1` as
  // simultaneous read and write of x.
  const seenReadThisLine = new Set<string>();
  for (const m of line.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const name = m[1];
    const resolved = frame.storagePointers.get(name) ?? name;
    if (resolved === writtenBase) continue;
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      if (!node.reads!.includes(resolved)) node.reads!.push(resolved);
      graph.edges.push({ from: node.id, to: resolved, kind: 'reads', line: lineNum });
      if (!seenReadThisLine.has(resolved)) {
        seenReadThisLine.add(resolved);
        pushTemporal(node, { kind: 'read', target: resolved, line: lineNum });
      }
    }
  }
}

/** Cap of per-function temporal-ordering entries. */
const TEMPORAL_ORDERING_CAP = 32;
/** Cap of per-function passes-memory edges. */
const PASSES_MEMORY_CAP = 8;
/** Cap of per-function captured `require(...)` conditions. */
const REQUIRES_CAP = 16;
/** Max char length stored for any single requires entry. */
const REQUIRES_MAX_LEN = 80;

function pushTemporal(
  node: RelationalNode,
  entry: { kind: 'read' | 'write' | 'call'; target: string; line: number },
): void {
  const list = (node.temporalOrdering ??= []);
  if (list.length >= TEMPORAL_ORDERING_CAP) return;
  list.push(entry);
}

/**
 * B6 — extract `require(cond, ...)` conditions. Uses a balanced-paren walker
 * so nested calls in the condition (`require(foo(bar) > 0, "...")`) survive
 * intact. Captures only the part of the arg list up to the first comma at
 * paren-depth 0 (the condition). Deduplicates and caps at REQUIRES_CAP.
 */
function extractRequires(line: string, node: RelationalNode): void {
  const list = (node.requires ??= []);
  let searchFrom = 0;
  while (list.length < REQUIRES_CAP) {
    const idx = line.indexOf('require', searchFrom);
    if (idx < 0) break;
    searchFrom = idx + 7;
    // Must be a standalone identifier (no preceding word char or `.`).
    if (idx > 0) {
      const prev = line[idx - 1];
      if (/[A-Za-z0-9_.$]/.test(prev)) continue;
    }
    // Skip optional whitespace then expect `(`.
    let p = idx + 7;
    while (p < line.length && /\s/.test(line[p])) p++;
    if (line[p] !== '(') continue;
    const close = findMatchingParen(line, p);
    if (close < 0) {
      // Probably a multi-line require — give up on this occurrence.
      searchFrom = p + 1;
      continue;
    }
    // Find the first comma at paren-depth 0 inside the arg list.
    let depth = 0;
    let commaAt = -1;
    for (let i = p + 1; i < close; i++) {
      const ch = line[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if (ch === ',' && depth === 0) {
        commaAt = i;
        break;
      }
    }
    const end = commaAt >= 0 ? commaAt : close;
    let cond = line.slice(p + 1, end).trim();
    if (cond.length > REQUIRES_MAX_LEN) cond = cond.slice(0, REQUIRES_MAX_LEN);
    if (cond.length > 0 && !list.includes(cond)) {
      list.push(cond);
      list.sort();
    }
    searchFrom = close + 1;
  }
}

/**
 * D5 — `passes-memory` edges. When a call's argument list mentions any
 * tracked memory/calldata local, emit `passes-memory` from the source
 * function to the bare callee string. Cap is enforced per frame.
 */
function maybeEmitPassesMemory(
  line: string,
  callIdxOnLine: number,
  callee: string,
  frame: BodyParseFrame,
  graph: RelationalGraph,
  lineNum: number,
): void {
  if (frame.passesMemoryCount >= PASSES_MEMORY_CAP) return;
  if (frame.memoryLocals.size === 0) return;
  // Find the `(` that follows `callee` on the line, then balanced-paren walk
  // to its close, then scan the arg substring for any tracked local name.
  const openIdx = line.indexOf('(', callIdxOnLine);
  if (openIdx < 0) return;
  const closeIdx = findMatchingParen(line, openIdx);
  if (closeIdx < 0) return;
  const argSlice = line.slice(openIdx + 1, closeIdx);
  for (const m of argSlice.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (frame.memoryLocals.has(m[1])) {
      graph.edges.push({
        from: frame.node.id,
        to: callee,
        kind: 'passes-memory',
        line: lineNum,
      });
      frame.passesMemoryCount += 1;
      return;
    }
  }
}

/** Split a Solidity param list at depth-0 commas (handles `mapping(a => b)`). */
function splitParamsAtDepth0(paramList: string): string[] {
  if (!paramList.trim()) return [];
  const parts: string[] = [];
  let buf = '';
  let depth = 0;
  for (let i = 0; i < paramList.length; i++) {
    const ch = paramList[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      if (buf.trim()) parts.push(buf.trim());
      buf = '';
      continue;
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts;
}

const RESERVED_FUNCTION_TOKENS = new Set([
  'require',
  'assert',
  'revert',
  'emit',
  'return',
  'if',
  'else',
  'for',
  'while',
  'do',
  'try',
  'catch',
  'function',
  'modifier',
  'event',
  'struct',
  'enum',
  'mapping',
  'address',
  'uint',
  'int',
  'bool',
  'bytes',
  'string',
  'memory',
  'calldata',
  'storage',
  'new',
  'delete',
  'this',
  'super',
  'msg',
  'block',
  'tx',
  'abi',
  'keccak256',
  'sha256',
  'ripemd160',
  'ecrecover',
  'addmod',
  'mulmod',
  'blockhash',
  'gasleft',
  'type',
  // Solidity built-in conversions that LOOK like calls.
  'uint8',
  'uint16',
  'uint32',
  'uint64',
  'uint128',
  'uint256',
  'int8',
  'int16',
  'int32',
  'int64',
  'int128',
  'int256',
  'bytes1',
  'bytes4',
  'bytes32',
]);

/**
 * Capitalized identifiers we DO recognize as real free functions / globals,
 * so the cast filter doesn't drop them. Currently empty — extend as we see
 * real false negatives in audits.
 */
const KNOWN_CAPITALIZED_FREE_FUNCTIONS = new Set<string>([]);

/**
 * Protocol-AGNOSTIC fallback set for `looksLikeState`. Triggered only when:
 *   (a) the per-contract `stateVarsByContract` scanner missed the var
 *       (multi-line struct/array decl, unusual modifier order, etc.), AND
 *   (b) the name isn't in the function's locals set.
 *
 * Earlier versions of this set were DeFi-biased (`balances`, `totalSupply`,
 * `shares`, `reserves`, `allocations`, …) — those names misfire on non-DeFi
 * protocols where they may appear as locals, parameters, or unrelated
 * identifiers, AND they don't help on non-DeFi protocols where the actual
 * state names (`anchors`, `provenWithdrawals`, `claimData`, etc.) aren't on
 * the list. Per the 2026-05-31 protocol-agnosticity audit, only universal
 * mutex/lock-like names that are reliably state across protocols remain:
 *   - `paused` — OZ Pausable's bool; common across protocols.
 *   - `_status` — OZ ReentrancyGuard's status word.
 *   - `_initialized` / `_initializing` — OZ Initializable storage bits.
 *
 * Everything else relies on (i) the contract's own state-var scanner and
 * (ii) the `_lowercase` / `s_*` prefix heuristic in `looksLikeState`.
 */
const KNOWN_STATE_HINTS = new Set([
  'paused',
  '_status',
  '_initialized',
  '_initializing',
]);

/**
 * Heuristic: name looks like a state variable.
 *
 *   1. Explicit hits in `KNOWN_STATE_HINTS` (always state).
 *   2. `_lowercase` / `s_*` prefix patterns — BUT only when the name is NOT
 *      a function-local. The prefix patterns are widely used for private
 *      locals too (`_temp`, `_idx`, `_cached`, `s_count`), so honoring the
 *      pattern blindly produces a lot of false reads/writes attribution.
 *      Locals are populated by the body parser from value-type params +
 *      body declarations. Storage-typed params are intentionally NOT in
 *      locals — they ARE protocol storage slots.
 */
function looksLikeState(name: string, locals?: Set<string>): boolean {
  if (KNOWN_STATE_HINTS.has(name)) return true;
  if (locals?.has(name)) return false;
  if (/^_[a-z]/.test(name)) return true;
  if (/^s_[a-z]/i.test(name)) return true;
  return false;
}

// ─── JSON I/O ────────────────────────────────────────────────────────────────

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
