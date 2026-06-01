/**
 * Memory-driven personalization seeds for the relational map's
 * PageRank ranker.
 *
 * Reads the per-target findings ledger and partitions locations into:
 *   - BOOST  — locations the previous audit produced a real finding
 *     (verdict_status ∈ TP_STATUSES, or falsification_status = 'confirmed'
 *     or 'pre-deployment-regression'). PageRank will lift these nodes and
 *     their graph neighbors on the next run.
 *   - SUPPRESS — locations a prior audit explicitly rejected
 *     (verdict_status = 'false_positive' or 'not_applicable', or
 *     falsification_status = 'disproved'). PageRank will down-weight
 *     these in the next run's personalization vector.
 *
 * Prefixes returned for `MemorySeedsMap` are resolved against the live
 * graph: for each (file, function) extracted from a record, we look up
 * all matching function nodes and emit the full `file::contract::name`
 * prefix. If no contract is resolvable from the graph (e.g., the file
 * isn't loaded this audit), we fall back to a `file::` prefix which the
 * `matchNodeIdsByPrefix` lookup still catches via `startsWith`.
 */

import type { MemoryFindingRecord } from './store.js';
import type { MemoryStore } from './store.js';
import type { RelationalGraph } from '../types/index.js';
import type { MemorySeedsMap } from '../context/relational-rank.js';
import { TP_STATUSES } from '../feedback/verdicts.js';

const FP_VERDICT_STATUSES = new Set(['false_positive', 'not_applicable']);
const CONFIRMED_FALSIFICATION_STATUSES = new Set([
  'confirmed',
  'pre-deployment-regression',
]);
const DISPROVED_FALSIFICATION_STATUSES = new Set([
  'disproved',
]);

export interface BuildRelationalSeedsOptions {
  /** Audit target — used to scope findings to the current repo. */
  target: string;
  /** Optional: skip seed generation entirely (default false). */
  disabled?: boolean;
}

export interface RelationalSeedsResult {
  seeds: MemorySeedsMap;
  /** Diagnostic — how many memory records contributed. */
  stats: {
    confirmedRecords: number;
    suppressedRecords: number;
    skippedRecords: number;
    resolvedConfirmedPrefixes: number;
    resolvedSuppressedPrefixes: number;
  };
}

/**
 * Build a {@link MemorySeedsMap} from the per-target findings ledger and
 * the live relational graph. Returns empty seeds if disabled or the store
 * has no data for this target.
 */
export async function buildRelationalSeeds(
  store: MemoryStore,
  graph: RelationalGraph,
  options: BuildRelationalSeedsOptions,
): Promise<RelationalSeedsResult> {
  const empty: RelationalSeedsResult = {
    seeds: { confirmedFindings: new Set(), notABugLocations: new Set() },
    stats: {
      confirmedRecords: 0,
      suppressedRecords: 0,
      skippedRecords: 0,
      resolvedConfirmedPrefixes: 0,
      resolvedSuppressedPrefixes: 0,
    },
  };
  if (options.disabled) return empty;

  let records: MemoryFindingRecord[] = [];
  try {
    records = await store.findingsForTarget(options.target);
  } catch {
    return empty;
  }
  if (records.length === 0) return empty;

  // Build (file, name) → set of node-id prefixes index once.
  const prefixIndex = buildPrefixIndex(graph);

  const confirmedPrefixes = new Set<string>();
  const suppressedPrefixes = new Set<string>();
  let confirmedRecords = 0;
  let suppressedRecords = 0;
  let skippedRecords = 0;

  for (const record of records) {
    const role = classifyRecord(record);
    if (role === 'skip') {
      skippedRecords++;
      continue;
    }
    const prefixes = resolvePrefixesForRecord(record, prefixIndex);
    if (prefixes.length === 0) {
      skippedRecords++;
      continue;
    }
    if (role === 'boost') {
      confirmedRecords++;
      for (const p of prefixes) confirmedPrefixes.add(p);
    } else {
      suppressedRecords++;
      for (const p of prefixes) suppressedPrefixes.add(p);
    }
  }

  return {
    seeds: {
      confirmedFindings: confirmedPrefixes,
      notABugLocations: suppressedPrefixes,
    },
    stats: {
      confirmedRecords,
      suppressedRecords,
      skippedRecords,
      resolvedConfirmedPrefixes: confirmedPrefixes.size,
      resolvedSuppressedPrefixes: suppressedPrefixes.size,
    },
  };
}

// ─── Internals ──────────────────────────────────────────────────────────────

type SeedRole = 'boost' | 'suppress' | 'skip';

function classifyRecord(record: MemoryFindingRecord): SeedRole {
  // Human verdict (when present) is authoritative. TP_STATUSES = real bug;
  // FP_VERDICT_STATUSES = explicit rejection. Anything else falls back to
  // auto-falsifier status, which is noisier.
  if (record.verdict_status && TP_STATUSES.includes(record.verdict_status)) {
    return 'boost';
  }
  if (record.verdict_status && FP_VERDICT_STATUSES.has(record.verdict_status)) {
    return 'suppress';
  }
  // No human verdict — defer to auto-falsifier outcome.
  if (record.falsification_status && CONFIRMED_FALSIFICATION_STATUSES.has(record.falsification_status)) {
    return 'boost';
  }
  if (record.falsification_status && DISPROVED_FALSIFICATION_STATUSES.has(record.falsification_status)) {
    return 'suppress';
  }
  return 'skip';
}

interface PrefixIndex {
  /** (file, name) → full `file::contract::name` prefixes. */
  byFileAndName: Map<string, Set<string>>;
  /** Set of file paths the graph has nodes for. */
  knownFiles: Set<string>;
}

function buildPrefixIndex(graph: RelationalGraph): PrefixIndex {
  const byFileAndName = new Map<string, Set<string>>();
  const knownFiles = new Set<string>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    knownFiles.add(node.file);
    const key = `${node.file}::${node.name}`;
    const prefix = `${node.file}::${node.contract}::${node.name}`;
    const set = byFileAndName.get(key) ?? new Set();
    set.add(prefix);
    byFileAndName.set(key, set);
  }
  return { byFileAndName, knownFiles };
}

/**
 * Resolve a single memory record to a list of seed prefixes.
 *
 * Strategy:
 *   1. If the record has a `root_cause_key`, parse the function name out
 *      (segment index 2: `<type>::<file>::<function>::<rest>`).
 *   2. Look up (file, function) in the prefix index → if matches, emit
 *      every `file::contract::function` prefix.
 *   3. If no matches but the file IS in the graph, emit a `file::` prefix
 *      (file-level fallback — still useful for chain hunters that consume
 *      every node in that file).
 *   4. If the file isn't in the graph either, return [] (skipped).
 */
function resolvePrefixesForRecord(
  record: MemoryFindingRecord,
  index: PrefixIndex,
): string[] {
  const fn = extractFunctionFromRootCauseKey(record.root_cause_key);
  if (fn) {
    const set = index.byFileAndName.get(`${record.file}::${fn}`);
    if (set && set.size > 0) return [...set];
  }
  if (index.knownFiles.has(record.file)) {
    return [`${record.file}::`];
  }
  return [];
}

function extractFunctionFromRootCauseKey(key: string | undefined): string | null {
  if (!key) return null;
  const parts = key.split('::');
  if (parts.length < 3) return null;
  const fn = parts[2].trim();
  if (!fn || /[^A-Za-z0-9_]/.test(fn)) return null;
  return fn;
}
