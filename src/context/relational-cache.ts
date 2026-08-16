/**
 * Layer 5 — Per-file relational graph cache.
 *
 * Cache key: per-file path + mtime + size + sha256(content). Any drift on
 * any of those invalidates the entry. We cache per-file so a single source
 * edit only invalidates that file; the orchestrator merges per-file caches
 * into the repo graph at pre-flight time.
 *
 * Cache path layout:
 *   cache/relational-graphs/<repoHashPrefix>/<sanitizedFilePath>.json
 *
 * `repoHashPrefix` is a stable 12-char prefix of sha256(sorted list of
 * .sol file paths in the repo). It changes when files are added/removed —
 * cheap protection against stale graphs from a re-scoped repo.
 */

import { createHash } from 'crypto';
import { promises as fs } from 'fs';
import { existsSync, readdirSync, statSync, unlinkSync } from 'fs';
import { dirname, join } from 'path';

import type { RelationalGraph } from '../types/index.js';
import { graphFromJSON, graphToJSON } from './relational-extract.js';
import { writeFileAtomically } from '../utils/atomic-file.js';

// ─── Public types ────────────────────────────────────────────────────────────

/**
 * Bump when the extractor's output shape or attribution logic changes in a
 * way that would silently re-use stale per-file graphs. Examples:
 *   - new edge kind added (consumers expect it)
 *   - looksLikeState/locals-suppression changes that shift read/write attribution
 *   - storage-pointer resolution rules change
 *
 * The cache key includes this number; bumping it forces every per-file
 * graph to be re-extracted on the next audit.
 *
 * Version history:
 *   1 — initial release
 *   2 — 2026-05-31: locals-suppression in looksLikeState; storage-typed
 *       params seeded into storagePointers (was new Map()).
 *   3 — 2026-05-31: KNOWN_STATE_HINTS reduced from DeFi-biased ~30-entry
 *       set to 4 universal entries (paused, _status, _initialized,
 *       _initializing); reduces fallback false-positives for non-DeFi
 *       protocols whose state names aren't in any hint list.
 *   4 — 2026-06-20: qualified call edges preserve full receiver paths and
 *       fallback extraction expands struct-field receiver types for params,
 *       locals, and state vars.
 *   5 — 2026-06-20: fallback extraction records `using Library for Type`
 *       rules and receiver type keys so extension-method dispatch resolves.
 *   6 — 2026-06-20: contract nodes record Solidity container type and
 *       call resolution expands interface-typed dispatch to concrete
 *       in-scope implementers.
 *   7 — 2026-07-03: fallback extraction records node source ranges for
 *       AST/range-first source slicing.
 *   8 — 2026-07-09: fallback extraction records function return types and
 *       graph-level struct field metadata for getter/struct-aware call
 *       resolution.
 */
export const EXTRACTOR_SCHEMA_VERSION = 8;

export interface CacheKey {
  repoHashPrefix: string;
  filePath: string;
  mtimeMs: number;
  size: number;
  sha256: string;
  /**
   * Identity of the extraction toolchain. Cached graphs are tied to the
   * extractor that produced them — if a user installs Slither (or uninstalls
   * it) between runs, the previous extractor's cache MUST NOT be returned,
   * because the call-edge quality differs materially. We default to
   * 'fallback' since the per-file extractor always runs the regex walker;
   * the Slither overlay is repo-level and tagged on the merged graph, not
   * per file.
   */
  extractor: string;
  /** Extractor logic version — see EXTRACTOR_SCHEMA_VERSION. */
  schemaVersion: number;
}

export interface CachedEntry {
  key: CacheKey;
  graph: RelationalGraph;
  /** Wall-clock cache timestamp for human debug only — not used for invalidation. */
  storedAt: number;
}

export interface CacheOptions {
  /** Absolute path to the cache root directory. Defaults to `<cwd>/cache/relational-graphs`. */
  cacheRoot?: string;
}

// ─── Repo hash ───────────────────────────────────────────────────────────────

/**
 * Compute a stable 12-char repo hash prefix from the sorted, normalized list
 * of `.sol` paths under the repo. Adding/removing a file changes the prefix
 * → cache miss on every file (intentional — re-scope means re-extract).
 */
export function computeRepoHashPrefix(solidityPaths: string[]): string {
  const normalized = [...solidityPaths]
    .map((p) => p.replace(/\\/g, '/'))
    .sort();
  const hash = createHash('sha256').update(normalized.join('\n')).digest('hex');
  return hash.slice(0, 12);
}

// ─── Per-file key ────────────────────────────────────────────────────────────

export function computeFileKey(
  repoHashPrefix: string,
  filePath: string,
  content: string,
  mtimeMs: number,
  extractor: string = 'fallback',
): CacheKey {
  return {
    repoHashPrefix,
    filePath,
    mtimeMs,
    size: content.length,
    sha256: createHash('sha256').update(content).digest('hex'),
    extractor,
    schemaVersion: EXTRACTOR_SCHEMA_VERSION,
  };
}

// ─── On-disk layout ──────────────────────────────────────────────────────────

function sanitizeRelative(filePath: string): string {
  return filePath
    .replace(/\\/g, '/')
    .split('/')
    .filter((part) => part.length > 0 && part !== '.' && part !== '..')
    .map((part) => part.replace(/[^A-Za-z0-9_.-]/g, '_'))
    .join('__') || 'root';
}

function cachePathFor(opts: Required<CacheOptions>, key: CacheKey): string {
  // Extractor sits in the path so cached graphs from a different toolchain
  // (e.g., a Slither-augmented run vs. a regex-only run) don't collide.
  const ext = key.extractor.replace(/[^A-Za-z0-9_-]/g, '_') || 'fallback';
  return join(opts.cacheRoot, key.repoHashPrefix, ext, `${sanitizeRelative(key.filePath)}.json`);
}

function resolveOpts(options?: CacheOptions): Required<CacheOptions> {
  return {
    cacheRoot: options?.cacheRoot ?? join(process.cwd(), 'cache', 'relational-graphs'),
  };
}

// ─── Read / Write ────────────────────────────────────────────────────────────

/**
 * Get a cached graph if the key matches what's stored. Returns null on miss,
 * corrupt entry, or mismatch.
 */
export async function getCachedGraph(
  key: CacheKey,
  options?: CacheOptions,
): Promise<RelationalGraph | null> {
  const opts = resolveOpts(options);
  const path = cachePathFor(opts, key);
  if (!existsSync(path)) return null;
  try {
    const raw = await fs.readFile(path, 'utf-8');
    const parsed = JSON.parse(raw) as { key: CacheKey; graph: unknown; storedAt: number };
    if (!keysMatch(parsed.key, key)) return null;
    return graphFromJSON(parsed.graph);
  } catch {
    return null;
  }
}

/** Persist a graph for a key. Creates the directory tree as needed. */
export async function setCachedGraph(
  key: CacheKey,
  graph: RelationalGraph,
  options?: CacheOptions,
): Promise<void> {
  const opts = resolveOpts(options);
  const path = cachePathFor(opts, key);
  await fs.mkdir(dirname(path), { recursive: true });
  const entry: CachedEntry = { key, graph, storedAt: Date.now() };
  const json = {
    key: entry.key,
    graph: graphToJSON(entry.graph),
    storedAt: entry.storedAt,
  };
  await writeFileAtomically(path, JSON.stringify(json));
}

function keysMatch(a: CacheKey, b: CacheKey): boolean {
  return (
    a.repoHashPrefix === b.repoHashPrefix &&
    a.filePath === b.filePath &&
    a.size === b.size &&
    a.sha256 === b.sha256 &&
    a.extractor === b.extractor &&
    // Schema-version mismatch = extractor logic upgraded since last cache write.
    // Treat as miss so the new logic re-extracts (avoids silent stale graphs).
    (a.schemaVersion ?? 0) === (b.schemaVersion ?? 0)
    // mtime omitted from match — content hash + size + extractor + schema are sufficient.
    // mtime is stored for debug only.
  );
}

/**
 * Cache pruning options. Defaults sized for typical audit workflows (repeated
 * runs over weeks; pre-loaded scope sets in the 10s-100s of files; ~5-50 KB
 * per cached file).
 */
export interface PruneOptions {
  /** Files older than this (in days) are deleted. Default 14. */
  maxAgeDays?: number;
  /** Total cache size cap in bytes. Oldest files deleted until under cap. Default 256 MB. */
  maxBytes?: number;
}

/**
 * Best-effort cache pruning. Deletes files older than `maxAgeDays` and then
 * trims the oldest until total size is under `maxBytes`. Errors are swallowed
 * (cache pruning failure is never fatal to an audit).
 */
export async function pruneCacheOnStartup(
  options?: CacheOptions,
  pruneOpts?: PruneOptions,
): Promise<void> {
  const opts = resolveOpts(options);
  const maxAgeDays = pruneOpts?.maxAgeDays ?? 14;
  const maxBytes = pruneOpts?.maxBytes ?? 256 * 1024 * 1024;
  if (!existsSync(opts.cacheRoot)) return;

  const cutoff = Date.now() - maxAgeDays * 24 * 60 * 60 * 1000;
  type Entry = { path: string; mtimeMs: number; size: number };
  const entries: Entry[] = [];

  // Walk <root>/<repoHash>/<extractor>/<file>.json (2-3 levels deep).
  function walk(dir: string, depth: number): void {
    if (depth > 4) return;
    let dents: string[];
    try {
      dents = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of dents) {
      const p = join(dir, name);
      try {
        const st = statSync(p);
        if (st.isDirectory()) {
          walk(p, depth + 1);
        } else if (st.isFile() && p.endsWith('.json')) {
          entries.push({ path: p, mtimeMs: st.mtimeMs, size: st.size });
        }
      } catch {
        // skip unreadable entries
      }
    }
  }
  walk(opts.cacheRoot, 0);

  // Age-based prune.
  let totalBytes = 0;
  const survivors: Entry[] = [];
  for (const e of entries) {
    if (e.mtimeMs < cutoff) {
      try { unlinkSync(e.path); } catch { /* swallow */ }
      continue;
    }
    survivors.push(e);
    totalBytes += e.size;
  }

  // Size-based prune: delete oldest until under cap.
  if (totalBytes > maxBytes) {
    survivors.sort((a, b) => a.mtimeMs - b.mtimeMs);
    for (const e of survivors) {
      if (totalBytes <= maxBytes) break;
      try { unlinkSync(e.path); } catch { /* swallow */ }
      totalBytes -= e.size;
    }
  }
}

/**
 * Convenience: read mtime in ms for a file, swallowing errors as 0.
 */
export function safeMtimeMs(absPath: string): number {
  try {
    return statSync(absPath).mtimeMs;
  } catch {
    return 0;
  }
}
