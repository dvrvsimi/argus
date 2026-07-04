import { spawn } from 'child_process';
import { readdirSync, readFileSync, rmSync } from 'fs';
import { join, resolve } from 'path';

import type { RelationalGraph, RelationalNode } from '../../../types/index.js';
import type { SlitherOverlayOptions, SlitherOverlayResult } from './public-types.js';

export async function extractRepoCallGraph(
  options: SlitherOverlayOptions,
): Promise<SlitherOverlayResult> {
  const empty: SlitherOverlayResult = { edges: [], succeeded: false, note: '' };
  const exec = options.slitherPath ?? 'slither';
  const timeoutMs = options.slitherTimeoutMs ?? 60_000;

  if (!(await binaryExists(exec))) {
    return { ...empty, note: 'slither not on PATH' };
  }

  const createdDot: string[] = [];
  try {
    const repoAbs = resolve(options.repoRoot);
    const args = ['.', '--print', 'call-graph', '--disable-color'];
    const before = new Set(listDot(repoAbs));
    const { code, stderr } = await runProcess(exec, args, repoAbs, timeoutMs);
    const dotFiles = listDot(repoAbs).filter((file) => !before.has(file));
    createdDot.push(...dotFiles);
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
    for (const file of createdDot) {
      try {
        rmSync(file, { force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }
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
    return readdirSync(dir)
      .filter((file) => file.endsWith('.dot'))
      .map((file) => join(dir, file))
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
    child.stdout.on('data', (data) => (stdout += data.toString()));
    child.stderr.on('data', (data) => (stderr += data.toString()));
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
