import { lstatSync, readdirSync, readFileSync } from 'fs';
import { mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

import type { RelationalGraph, RelationalNode } from '../../../types/index.js';
import type { SlitherOverlayOptions, SlitherOverlayResult } from './public-types.js';
import {
  discoverFrameworkSubtrees,
  isFrameworkRoot,
  reanchorScopeFile,
} from '../../../static-analysis/slot-graph-loader.js';
import { sanitizedTargetEnvFor } from '../../../utils/child-env.js';
import { runTargetProcess, type TargetProcessResult } from '../../../utils/subprocess.js';
import type { SandboxedProcessInvoker } from '../../../static-analysis/slot-graph-loader.js';

export async function extractRepoCallGraph(
  options: SlitherOverlayOptions,
): Promise<SlitherOverlayResult> {
  const empty: SlitherOverlayResult = { edges: [], succeeded: false, note: '' };
  const sealed = options.sandboxInvoker !== undefined;
  const exec = sealed ? options.pythonBin : options.slitherPath ?? 'slither';
  const versionPrefixArgs = sealed ? ['-m', 'slither'] : [];
  const timeoutMs = options.slitherTimeoutMs ?? 60_000;

  if (!exec || (sealed && !options.callgraphScriptPath)) {
    return { ...empty, note: 'pinned Python interpreter or callgraph script is unavailable' };
  }

  if (!(await binaryExists(exec, versionPrefixArgs, options.executionContext, options.sandboxInvoker))) {
    return { ...empty, note: 'slither not on PATH' };
  }

  const repoAbs = resolve(options.repoRoot);
  const scopeFiles = options.scopeFiles ?? [];
  if (!isFrameworkRoot(repoAbs)) {
    const subtrees = await discoverFrameworkSubtrees(repoAbs, scopeFiles);
    if (subtrees.length > 0) {
      const results: SlitherOverlayResult[] = [];
      const failures: string[] = [];
      for (const subtree of subtrees) {
        const subtreeScope =
          scopeFiles.length > 0
            ? scopeFiles
                .map((file) => reanchorScopeFile(file, subtree))
                .filter((file): file is string => file !== null)
            : undefined;
        if (scopeFiles.length > 0 && (!subtreeScope || subtreeScope.length === 0)) continue;
        const result = await extractRepoCallGraph({
          ...options,
          repoRoot: resolve(repoAbs, subtree),
          scopeFiles: subtreeScope,
        });
        if (result.succeeded) results.push(result);
        else failures.push(`${subtree}: ${result.note}`);
      }
      const edges = dedupeOverlayEdges(results.flatMap((result) => result.edges));
      if (edges.length > 0) {
        return {
          edges,
          succeeded: true,
          note: `slither parsed ${edges.length} edge(s) across ${results.length} subtree(s)${failures.length ? `; ${failures.length} subtree(s) failed: ${failures.slice(0, 3).join(' | ')}` : ''}`,
        };
      }
      return {
        ...empty,
        note: failures.length > 0
          ? `all slither subtree call-graph extractions failed: ${failures.slice(0, 3).join(' | ')}`
          : 'no framework subtree intersected scope',
      };
    }
  }

  const outputDir = options.sandboxInvoker
    ? undefined
    : await mkdtemp(join(options.executionContext?.tempDir ?? tmpdir(), 'argus-slither-callgraph-'));
  let scopeSidecarDir: string | undefined;
  try {
    // Run the printer from a scratch directory and point Slither at the
    // absolute repo. Call-graph DOT output is therefore never written into
    // or deleted from the audited clone.
    const args = sealed
      ? [options.callgraphScriptPath!, repoAbs]
      : [repoAbs, '--print', 'call-graph', '--disable-color'];
    if (sealed && scopeFiles.length > 0) {
      scopeSidecarDir = await mkdtemp(join(options.executionContext?.tempDir ?? tmpdir(), 'argus-callgraph-scope-'));
      const scopeFile = join(scopeSidecarDir, 'scope-files.json');
      await writeFile(scopeFile, JSON.stringify(scopeFiles), 'utf8');
      args.push('--scope-file', scopeFile);
    }
    const processResult = await runProcess(
      exec,
      args,
      outputDir ?? repoAbs,
      timeoutMs,
      options.executionContext,
      options.sandboxInvoker,
    );
    const { code, stderr } = processResult;
    if (sealed) {
      if (code !== 0) return { ...empty, note: `callgraph extractor exit ${code}: ${stderr.slice(0, 300)}` };
      if (processResult.stdout.length > 16 * 1024 * 1024) return { ...empty, note: 'callgraph extractor output exceeded the bound' };
      const parsed = JSON.parse(processResult.stdout) as {
        schemaVersion?: unknown;
        edges?: unknown;
        truncated?: unknown;
        stats?: { functions?: unknown; scopedFunctions?: unknown; internalCalls?: unknown; highLevelCalls?: unknown; libraryCalls?: unknown };
      };
      if (parsed.schemaVersion !== '1.0' || !Array.isArray(parsed.edges) || parsed.edges.length > 200_000 || parsed.truncated === true) {
        return { ...empty, note: 'callgraph extractor output failed schema or completeness checks' };
      }
      const edges = parsed.edges.filter(isOverlayEdge);
      if (edges.length !== parsed.edges.length) return { ...empty, note: 'callgraph extractor emitted an invalid edge' };
      const stats = parsed.stats;
      const boundedStats = stats && [stats.functions, stats.scopedFunctions, stats.internalCalls, stats.highLevelCalls, stats.libraryCalls]
        .every((value) => Number.isInteger(value) && Number(value) >= 0)
        ? `; functions=${stats.functions} scoped=${stats.scopedFunctions} calls=${Number(stats.internalCalls) + Number(stats.highLevelCalls) + Number(stats.libraryCalls)}`
        : '';
      return { edges: dedupeOverlayEdges(edges), succeeded: true, note: `pinned callgraph extracted ${edges.length} edge(s)${boundedStats}` };
    }
    const artifactRoot = processResult.sandboxOutputRoot ?? outputDir;
    const dotFiles = artifactRoot ? listDot(artifactRoot) : [];
    if (dotFiles.length === 0) {
      return {
        ...empty,
        note: code !== 0 ? `slither exit ${code}: ${stderr.slice(0, 200)}` : 'slither produced no DOT files',
      };
    }
    const edges: SlitherOverlayResult['edges'] = [];
    for (const file of dotFiles) {
      const dot = readFileSync(file, 'utf-8');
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
    if (outputDir) await rm(outputDir, { recursive: true, force: true }).catch(() => {});
    if (scopeSidecarDir) await rm(scopeSidecarDir, { recursive: true, force: true }).catch(() => {});
  }
}

function isOverlayEdge(value: unknown): value is SlitherOverlayResult['edges'][number] {
  if (!value || typeof value !== 'object') return false;
  const edge = value as Record<string, unknown>;
  return ['fromContract', 'fromFunction', 'toContract', 'toFunction'].every((key) =>
    typeof edge[key] === 'string' && (edge[key] as string).length > 0 && (edge[key] as string).length <= 1_024) &&
    (edge.fromSignature === undefined ||
      (typeof edge.fromSignature === 'string' && edge.fromSignature.length > 0 && edge.fromSignature.length <= 4_096)) &&
    (edge.toSignature === undefined ||
      (typeof edge.toSignature === 'string' && edge.toSignature.length > 0 && edge.toSignature.length <= 4_096)) &&
    (edge.callType === 'internal' || edge.callType === 'external');
}

export function parseSlitherCallGraphDot(dot: string): SlitherOverlayResult['edges'] {
  const edges: SlitherOverlayResult['edges'] = [];

  const numToContract = new Map<string, string>();
  for (const match of dot.matchAll(/cluster_(\d+)_(\w+)/g)) numToContract.set(match[1], match[2]);
  const nodeToFunc = new Map<string, string>();
  for (const match of dot.matchAll(/"(\d+_[^"]+)"\s*\[label="([^"]*)"\]/g)) nodeToFunc.set(match[1], match[2]);
  const numOf = (id: string): string => id.match(/^(\d+)_/)?.[1] ?? '';
  const funcOf = (id: string): string => nodeToFunc.get(id) ?? id.replace(/^\d+_/, '');

  for (const match of dot.matchAll(/"(\d+_[^"]+)"\s*->\s*"(\d+_[^"]+)"\s*(\[[^\]]*\])?/g)) {
    const [, srcId, dstId, attrs] = match;
    const srcContract = numToContract.get(numOf(srcId)) ?? numOf(srcId);
    const dstContract = numToContract.get(numOf(dstId)) ?? numOf(dstId);
    const srcLabel = funcOf(srcId);
    const dstLabel = funcOf(dstId);
    const isDashed = attrs ? /style\s*=\s*dashed/.test(attrs) : false;
    edges.push({
      fromContract: srcContract,
      fromFunction: stripSignature(srcLabel),
      fromSignature: normalizeSlitherSignature(srcLabel),
      toContract: dstContract,
      toFunction: stripSignature(dstLabel),
      toSignature: normalizeSlitherSignature(dstLabel),
      callType: isDashed || srcContract !== dstContract ? 'external' : 'internal',
    });
  }
  if (edges.length > 0) return edges;

  for (const match of dot.matchAll(/"([A-Za-z_]\w*)\.([^"]+)"\s*->\s*"([A-Za-z_]\w*)\.([^"]+)"\s*(\[[^\]]*\])?/g)) {
    const [, srcContract, srcFunc, dstContract, dstFunc, attrs] = match;
    const isDashed = attrs ? /style\s*=\s*dashed/.test(attrs) : false;
    edges.push({
      fromContract: srcContract,
      fromFunction: stripSignature(srcFunc),
      fromSignature: normalizeSlitherSignature(srcFunc),
      toContract: dstContract,
      toFunction: stripSignature(dstFunc),
      toSignature: normalizeSlitherSignature(dstFunc),
      callType: isDashed || srcContract !== dstContract ? 'external' : 'internal',
    });
  }
  return edges;
}

export function applySlitherOverlay(
  graph: RelationalGraph,
  overlay: SlitherOverlayResult,
): { added: number; skipped: number } {
  if (!overlay.succeeded || overlay.edges.length === 0) {
    return { added: 0, skipped: 0 };
  }
  const byTuple = new Map<string, RelationalNode[]>();
  const bySignature = new Map<string, RelationalNode[]>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    const key = `${node.contract}::${node.name}`;
    const list = byTuple.get(key) ?? [];
    list.push(node);
    byTuple.set(key, list);
    if (node.signature) {
      const signatureKey = `${node.contract}::${node.signature}`;
      const signatureList = bySignature.get(signatureKey) ?? [];
      signatureList.push(node);
      bySignature.set(signatureKey, signatureList);
    }
  }
  let added = 0;
  let skipped = 0;
  const existingKeys = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.kind === 'calls') {
      existingKeys.add(`${edge.from}>>${edge.callType ?? 'internal'}>>${edge.to}`);
    }
  }
  for (const overlayEdge of overlay.edges) {
    const srcKey = `${overlayEdge.fromContract}::${overlayEdge.fromFunction}`;
    const srcNodes = overlayEdge.fromSignature
      ? bySignature.get(`${overlayEdge.fromContract}::${overlayEdge.fromSignature}`) ?? byTuple.get(srcKey)
      : byTuple.get(srcKey);
    if (!srcNodes || srcNodes.length === 0) {
      skipped++;
      continue;
    }
    const dstTupleKey = `${overlayEdge.toContract}::${overlayEdge.toFunction}`;
    const dstNodes = overlayEdge.toSignature
      ? bySignature.get(`${overlayEdge.toContract}::${overlayEdge.toSignature}`) ?? byTuple.get(dstTupleKey)
      : byTuple.get(dstTupleKey);
    const targets = dstNodes && dstNodes.length > 0
      ? dstNodes.map((node) => node.id)
      : [`${overlayEdge.toContract}.${overlayEdge.toFunction}`];
    for (const srcNode of srcNodes) {
      for (const to of targets) {
        const key = `${srcNode.id}>>${overlayEdge.callType}>>${to}`;
        if (existingKeys.has(key)) {
          skipped++;
          continue;
        }
        existingKeys.add(key);
        graph.edges.push({ from: srcNode.id, to, kind: 'calls', callType: overlayEdge.callType });
        if (!srcNode.calls?.includes(to)) {
          srcNode.calls = [...(srcNode.calls ?? []), to];
        }
        added++;
      }
    }
  }
  return { added, skipped };
}

function listDot(dir: string): string[] {
  try {
    const files = readdirSync(dir)
      .filter((file) => file.endsWith('.dot'))
      .map((file) => join(dir, file))
      .sort();
    if (files.length > 256) return [];
    let aggregateBytes = 0;
    for (const file of files) {
      const info = lstatSync(file);
      if (!info.isFile() || info.isSymbolicLink() || info.size > 2 * 1024 * 1024) return [];
      aggregateBytes += info.size;
      if (aggregateBytes > 16 * 1024 * 1024) return [];
    }
    return files;
  } catch {
    return [];
  }
}

function dedupeOverlayEdges(
  edges: SlitherOverlayResult['edges'],
): SlitherOverlayResult['edges'] {
  const seen = new Set<string>();
  const out: SlitherOverlayResult['edges'] = [];
  for (const edge of edges) {
    const from = edge.fromSignature ?? edge.fromFunction;
    const to = edge.toSignature ?? edge.toFunction;
    const key = `${edge.fromContract}.${from}>>${edge.callType}>>${edge.toContract}.${to}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(edge);
  }
  return out;
}

function stripSignature(funcName: string): string {
  const parenIdx = funcName.indexOf('(');
  return parenIdx >= 0 ? funcName.slice(0, parenIdx) : funcName;
}

function normalizeSlitherSignature(funcName: string): string | undefined {
  const trimmed = funcName.trim();
  return trimmed.includes('(') && trimmed.includes(')') ? trimmed : undefined;
}

async function binaryExists(
  name: string,
  prefixArgs: string[],
  executionContext?: SlitherOverlayOptions['executionContext'],
  sandboxInvoker?: SandboxedProcessInvoker,
): Promise<boolean> {
  try {
    // Roadmap §3.1: the probe must run inside the audit execution context
    // when one exists — the raw runProcess fallback reaches the shared
    // per-UID home, which stays reachable for standalone/test callers only.
    // Process startup can exceed three seconds under a fully parallel test or
    // audit host. Keep this a bounded local preflight without making ordinary
    // scheduler contention look like a missing binary.
    const { code } = await runProcess(name, [...prefixArgs, '--version'], process.cwd(), 10_000, executionContext, sandboxInvoker);
    return code === 0;
  } catch {
    return false;
  }
}

interface ProcessResult {
  stdout: string;
  stderr: string;
  code: number | null;
  sandboxOutputRoot?: string;
}

/**
 * Roadmap §3.3 hardened wrapper: absolute executable resolution, hard
 * deadline with process-group kill, and bounded output tails. Timeout
 * rejects (callers treat it as a non-fatal overlay failure).
 */
async function runProcess(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs: number,
  executionContext?: SlitherOverlayOptions['executionContext'],
  sandboxInvoker?: SandboxedProcessInvoker,
): Promise<ProcessResult> {
  const invoke = sandboxInvoker ?? runTargetProcess;
  const result: TargetProcessResult & { sandboxOutputRoot?: string } = await invoke({
    command: cmd,
    args,
    cwd,
    env: executionContext?.envFor('slither') ?? sanitizedTargetEnvFor('slither'),
    timeoutMs,
  });
  if (result.status === 'timeout' || result.status === 'startup-timeout') {
    throw new Error(`process ${cmd} timed out after ${timeoutMs}ms`);
  }
  if (result.status === 'spawn-error') {
    throw new Error(result.error ?? `failed to spawn ${cmd}`);
  }
  if (result.status !== 'ok' && result.code === 0) {
    throw new Error(result.error ?? `sandbox rejected ${cmd} result (${result.status})`);
  }
  return {
    stdout: result.stdout,
    stderr: result.stderr,
    code: result.code,
    ...(result.sandboxOutputRoot ? { sandboxOutputRoot: result.sandboxOutputRoot } : {}),
  };
}
