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
  RelationalQualitySummary,
} from '../types/index.js';
import type { MemorySeedsMap } from './relational-rank.js';

import { augmentGraph } from './relational/augmentation.js';
import {
  computeFileKey,
  computeRepoHashPrefix,
  getCachedGraph,
  pruneCacheOnStartup,
  setCachedGraph,
  safeMtimeMs,
  type CacheOptions,
} from './relational-cache.js';
import {
  emptyGraph,
  extractFileGraph,
  mergeGraphs,
} from './relational/parser.js';
import {
  applySlitherOverlay,
  extractRepoCallGraph,
} from './relational/overlay.js';
import {
  applySlitherSemanticOverlay,
  extractRepoSemanticGraph,
} from './relational/extractor/slither-semantic.js';
import {
  summarizeRelationalGraphQuality,
} from './relational/quality.js';
import { buildRelationalContext } from './relational/rendering.js';
import { type RankableHunter } from './relational-rank.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';
import type { SandboxedProcessInvoker } from '../static-analysis/slot-graph-loader.js';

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
  /** Permit compiler-backed analysis that may execute target build configuration. */
  allowTargetExecution?: boolean;
  /** Audit-scoped execution context (roadmap §3.1) for slither subprocesses. */
  executionContext?: TargetExecutionContext;
  /** Manifest-pinned analyzer runtime used by both Slither overlays. */
  analyzer?: {
    pythonBin: string;
    slitherPath: string;
    sandboxInvoker: SandboxedProcessInvoker;
    scopePathMappings: ReadonlyArray<{ targetPrefix: string; projectPrefix: string }>;
    callgraphScriptPath: string;
  };
  /** Reachability BFS depth for augmentation. Defaults to 4. */
  reachabilityDepth?: number;
  /**
   * Async provider for memory-driven personalization seeds. Called after
   * extraction + augmentation so it can resolve memory-record (file, fn)
   * pairs against live graph node ids. Confirmed-finding locations are
   * boosted; notABug / disproved locations are suppressed. Omitted = no
   * seed adjustment (uniform PageRank baseline). Failures are logged and
   * treated as "no seeds" — never fatal.
   */
  memorySeedsProvider?: (
    graph: RelationalGraph,
  ) => Promise<{
    seeds: MemorySeedsMap;
    stats?: NonNullable<PipelineResult['stats']['memorySeeds']>;
  } | undefined>;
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
    quality: RelationalQualitySummary;
    /** Token estimate of each per-hunter injection slice. */
    perHunterTokens: Record<string, number>;
    /** Memory-seed builder stats when a provider was supplied; otherwise undefined. */
    memorySeeds?: {
      confirmedRecords: number;
      suppressedRecords: number;
      skippedRecords: number;
      confirmedPrefixes: number;
      suppressedPrefixes: number;
    };
  };
}

export async function runRelationalPipeline(
  options: PipelineOptions,
): Promise<PipelineResult> {
  const log = options.logger ?? ((m) => console.error(m));
  const start = Date.now();

  // Best-effort maintenance belongs at the cache's only production entry
  // point. Keeping this here prevents the graph cache from growing without
  // bound while preserving the pipeline's non-fatal cache semantics.
  await pruneCacheOnStartup(options.cacheOptions);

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

  // ─── Optional Slither semantic overlay ────────────────────────────────
  // This is the deeper SlithIR-backed analysis path: source ranges, IR
  // calls, value movement, guards, and state writes. It is advisory and
  // non-fatal; fallback graph facts remain the baseline when Slither cannot
  // compile the repo.
  let semanticNote = 'skipped';
  if (!options.forceFallback && options.allowTargetExecution === true && options.analyzer && solFiles.length > 0) {
    try {
      const semantic = await extractRepoSemanticGraph({
        repoRoot: options.repoRoot,
        scopeFiles: solFiles.map((file) => file.path),
        executionContext: options.executionContext,
        pythonBin: options.analyzer?.pythonBin,
        sandboxInvoker: options.analyzer?.sandboxInvoker,
        scopePathMappings: options.analyzer?.scopePathMappings,
      });
      const stats = applySlitherSemanticOverlay(merged, semantic);
      semanticNote = semantic.succeeded
        ? `overlay functions=${stats.functionsApplied} operations=${stats.operationsApplied} edges=${stats.edgesAdded} (${semantic.note})`
        : `not applied (${semantic.note})`;
    } catch (err) {
      semanticNote = `error: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  // ─── Optional Slither call-graph overlay ──────────────────────────────
  // Slither requires solc + project context (Foundry/Hardhat). We try it
  // ONCE at the repo root after per-file extraction is done and let it
  // overlay better-resolved call edges on top of the regex-extracted nodes.
  // Failure is non-fatal — log and continue with the regex graph.
  let slitherNote = 'skipped';
  if (!options.forceFallback && options.allowTargetExecution === true && options.analyzer && solFiles.length > 0) {
    try {
      const overlay = await extractRepoCallGraph({
        repoRoot: options.repoRoot,
        scopeFiles: solFiles.map((file) => file.path),
        executionContext: options.executionContext,
        slitherPath: options.analyzer?.slitherPath,
        pythonBin: options.analyzer?.pythonBin,
        callgraphScriptPath: options.analyzer?.callgraphScriptPath,
        sandboxInvoker: options.analyzer?.sandboxInvoker,
      });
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
  const quality = summarizeRelationalGraphQuality(merged);
  const stats: PipelineResult['stats'] = {
    totalFiles: options.files.length,
    solidityFiles: solFiles.length,
    cacheReused,
    cacheMissed,
    extractorCounts,
    extractionMs,
    totalNodes: merged.nodes.size,
    totalEdges: merged.edges.length,
    quality,
    perHunterTokens: {},
  };

  log(
    `[GRAPH] Extracted ${merged.nodes.size} nodes (functions + contracts + vars) and ${merged.edges.length} edges across ${solFiles.length} files in ${extractionMs} ms (fallback=${extractorCounts.fallback ?? 0}, merged-cached=${extractorCounts.merged ?? 0})`,
  );
  log(`[GRAPH] Cached ${cacheReused}/${solFiles.length} files reused, ${cacheMissed} extracted`);
  log(`[GRAPH] Slither semantic: ${semanticNote}`);
  log(`[GRAPH] Slither overlay: ${slitherNote}`);
  log(
    `[GRAPH] Call resolution: ${quality.resolvedCallEdges}/${quality.callEdges} resolved ` +
    `(${quality.resolvedQualifiedCallEdges} qualified, ${quality.resolvedBareCallEdges} bare), ` +
    `${quality.unresolvedCallEdges} unresolved (${quality.unresolvedQualifiedCallEdges} qualified, ${quality.unresolvedBareCallEdges} bare)`,
  );
  const typedResolutionMisses = Math.max(0, quality.unresolvedQualifiedCallEdges - quality.lowLevelCallEdges);
  if (quality.callEdges > 0 && typedResolutionMisses / quality.callEdges >= 0.25) {
    log('[GRAPH][WARN] High unresolved qualified-call rate; receiver/member-type resolution is likely the current bottleneck');
  }

  // ─── Memory seeds (optional) ──────────────────────────────────────────
  // Builder runs AFTER extraction + augmentation so it can resolve
  // (file, function) pairs to live graph node ids. Failure is non-fatal —
  // we fall back to uniform personalization.
  let memorySeeds: MemorySeedsMap | undefined;
  let memorySeedsStats: PipelineResult['stats']['memorySeeds'];
  if (options.memorySeedsProvider) {
    try {
      const result = await options.memorySeedsProvider(merged);
      memorySeeds = result?.seeds;
      memorySeedsStats = result?.stats;
      if (memorySeeds) {
        const boost = memorySeeds.confirmedFindings.size;
        const suppress = memorySeeds.notABugLocations.size;
        if (boost > 0 || suppress > 0) {
          log(`[GRAPH] Memory seeds: ${boost} boost prefix(es), ${suppress} suppress prefix(es)`);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log(`[GRAPH] Memory-seeds builder failed (continuing without): ${msg}`);
    }
  }

  // Build per-hunter injection slices.
  const contextByHunter: Record<string, RelationalContext> = {};
  for (const hunter of options.hunters) {
    const ctx = buildRelationalContext(merged, {
      hunter,
      tokenBudget: options.tokenBudget,
      memorySeeds,
    });
    contextByHunter[hunter] = ctx;
  }
  // Per-hunter token counts: surface in run-summary observability AND in
  // logs so operators can see slice-by-slice variance (a hunter whose
  // slice is much smaller than the budget often means the graph is too
  // sparse to fill it for that personalization).
  const perHunterTokens: Record<string, number> = {};
  for (const hunter of options.hunters) {
    const tokens = contextByHunter[hunter]?.tokenEstimate ?? 0;
    perHunterTokens[hunter] = tokens;
    log(`[GRAPH] Injected ${tokens} tokens for ${hunter} (budget ${options.tokenBudget ?? 4096})`);
  }
  stats.perHunterTokens = perHunterTokens;
  stats.memorySeeds = memorySeedsStats;

  return { graph: merged, contextByHunter, stats };
}
