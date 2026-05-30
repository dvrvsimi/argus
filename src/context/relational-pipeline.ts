/**
 * Pre-flight pipeline: cache → extract → augment → per-hunter inject.
 *
 * Called from the orchestrator once per audit, after scope is loaded and
 * before hunter dispatch. Produces a single repo-wide `RelationalGraph` and
 * a map of pre-built per-hunter `<relational_context>` slices that the
 * coordinator splices into each hunter prompt.
 */

import { join } from 'path';

import type {
  RelationalContext,
  RelationalGraph,
} from '../types/index.js';

import { augmentGraph } from './relational-augment.js';
import {
  computeFileKey,
  computeRepoHashPrefix,
  getCachedGraph,
  setCachedGraph,
  safeMtimeMs,
  type CacheOptions,
} from './relational-cache.js';
import {
  applySlitherOverlay,
  emptyGraph,
  extractFileGraph,
  extractRepoCallGraph,
  mergeGraphs,
} from './relational-extract.js';
import { buildRelationalContext } from './relational-inject.js';
import { type RankableHunter } from './relational-rank.js';

export interface PipelineOptions {
  /** Absolute path to the repo root (for Slither cwd + cache key computation). */
  repoRoot: string;
  /** Loaded source files. Non-`.sol` files are filtered out automatically. */
  files: Array<{ path: string; content: string }>;
  /** Hunter types to pre-build injection slices for. */
  hunters: RankableHunter[];
  /** Per-hunter token budget for the injection. Defaults to 4096. */
  tokenBudget?: number;
  /** Cache root override. */
  cacheOptions?: CacheOptions;
  /** Force the fallback extractor (used by tests). */
  forceFallback?: boolean;
  /** Reachability BFS depth for augmentation. Defaults to 4. */
  reachabilityDepth?: number;
  /** Logger (defaults to console.error). */
  logger?: (message: string) => void;
}

export interface PipelineResult {
  graph: RelationalGraph;
  contextByHunter: Record<string, RelationalContext>;
  stats: {
    totalFiles: number;
    solidityFiles: number;
    cacheReused: number;
    cacheMissed: number;
    extractorCounts: Record<string, number>;
    extractionMs: number;
    totalNodes: number;
    totalEdges: number;
  };
}

export async function runRelationalPipeline(
  options: PipelineOptions,
): Promise<PipelineResult> {
  const log = options.logger ?? ((m) => console.error(m));
  const start = Date.now();

  const solFiles = options.files.filter((f) => f.path.endsWith('.sol'));
  const repoHashPrefix = computeRepoHashPrefix(solFiles.map((f) => f.path));
  const extractorCounts: Record<string, number> = {};
  let cacheReused = 0;
  let cacheMissed = 0;

  const perFileGraphs: RelationalGraph[] = [];
  const fileExtractors: Record<string, 'slither' | 'fallback'> = {};
  // Per-file extractor is always the regex walker now — the Slither overlay
  // runs once at the repo level after merging. Cache the per-file regex
  // graphs under the 'fallback' extractor tag.
  const perFileExtractorTag = 'fallback';
  for (const file of solFiles) {
    const absPath = join(options.repoRoot, file.path);
    const key = computeFileKey(
      repoHashPrefix,
      file.path,
      file.content,
      safeMtimeMs(absPath),
      perFileExtractorTag,
    );
    const graph = await getCachedGraph(key, options.cacheOptions);
    if (graph) {
      perFileGraphs.push(graph);
      cacheReused++;
      const ext = graph.extractor === 'fallback' ? 'fallback' : 'merged';
      extractorCounts[ext] = (extractorCounts[ext] ?? 0) + 1;
      if (graph.extractor === 'fallback') {
        fileExtractors[file.path] = graph.extractor;
      }
      continue;
    }
    const { graph: fresh, extractor } = await extractFileGraph(file.path, file.content, {
      repoRoot: options.repoRoot,
      forceFallback: options.forceFallback,
    });
    perFileGraphs.push(fresh);
    cacheMissed++;
    extractorCounts[extractor] = (extractorCounts[extractor] ?? 0) + 1;
    if (extractor === 'fallback') {
      fileExtractors[file.path] = extractor;
      try {
        await setCachedGraph(key, fresh, options.cacheOptions);
      } catch {
        // best-effort
      }
    }
  }

  const merged = solFiles.length > 0 ? mergeGraphs(perFileGraphs, fileExtractors) : emptyGraph('empty');

  // ─── Optional Slither call-graph overlay ──────────────────────────────
  // Slither requires solc + project context (Foundry/Hardhat). We try it
  // ONCE at the repo root after per-file extraction is done and let it
  // overlay better-resolved call edges on top of the regex-extracted nodes.
  // Failure is non-fatal — log and continue with the regex graph.
  let slitherNote = 'skipped';
  if (!options.forceFallback && solFiles.length > 0) {
    try {
      const overlay = await extractRepoCallGraph({ repoRoot: options.repoRoot });
      const stats = applySlitherOverlay(merged, overlay);
      slitherNote = overlay.succeeded
        ? `overlay added=${stats.added} skipped=${stats.skipped} (${overlay.note})`
        : `not applied (${overlay.note})`;
      if (overlay.succeeded) {
        merged.extractor = 'slither';
      }
    } catch (err) {
      slitherNote = `error: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  // Augment in place (roles + state machines + reachability).
  augmentGraph(merged, {
    files: solFiles,
    reachabilityDepth: options.reachabilityDepth ?? 4,
  });

  const extractionMs = Date.now() - start;
  const stats = {
    totalFiles: options.files.length,
    solidityFiles: solFiles.length,
    cacheReused,
    cacheMissed,
    extractorCounts,
    extractionMs,
    totalNodes: merged.nodes.size,
    totalEdges: merged.edges.length,
  };

  log(
    `[GRAPH] Extracted ${merged.nodes.size} nodes (functions + contracts + vars) and ${merged.edges.length} edges across ${solFiles.length} files in ${extractionMs} ms (fallback=${extractorCounts.fallback ?? 0}, merged-cached=${extractorCounts.merged ?? 0})`,
  );
  log(`[GRAPH] Cached ${cacheReused}/${solFiles.length} files reused, ${cacheMissed} extracted`);
  log(`[GRAPH] Slither overlay: ${slitherNote}`);

  // Build per-hunter injection slices.
  const contextByHunter: Record<string, RelationalContext> = {};
  for (const hunter of options.hunters) {
    const ctx = buildRelationalContext(merged, {
      hunter,
      tokenBudget: options.tokenBudget,
    });
    contextByHunter[hunter] = ctx;
  }
  const sampleHunter = options.hunters[0];
  if (sampleHunter && contextByHunter[sampleHunter]) {
    const tokens = contextByHunter[sampleHunter].tokenEstimate;
    log(`[GRAPH] Injected ${tokens} tokens per hunter (sample: ${sampleHunter}; budget ${options.tokenBudget ?? 4096})`);
  }

  return { graph: merged, contextByHunter, stats };
}
