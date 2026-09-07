/**
 * Acquisition-manifest scoping.
 *
 * When a verified-source acquisition step runs, it writes an
 * `argus-acquisition.json` next to each materialized source tree. The
 * manifest is the authoritative address→source map for the audit: a list of
 * `{contract, address, files, entry}`, where `entry` is the repo-relative
 * path (relative to the manifest's own directory) of the deployed contract's
 * top-level source file.
 *
 * Auditing the PARENT directory that holds several such trees (a monorepo or
 * a dir of cloned verified-source trees) used to broad-glob every `.sol` —
 * pulling in forge `out/` artifacts, vendored `lib/` deps, tests, and the
 * embedded solady/openzeppelin/uma trees shipped inside each verified-source
 * snapshot. Only the manifest `entry` files (and their import closure) are
 * actually in scope.
 *
 * This module discovers every manifest under the audit root (the root itself
 * plus immediate subdirectories — the `*-deployed/` trees), parses them, and
 * resolves:
 *   - PRIMARY hunt targets: the union of `entry` files (repo-relative to the
 *     audit root), de-duplicated and excluded-aware.
 *   - EVIDENCE/context: each entry's transitive import closure (resolved via
 *     the tree's foundry remappings + relative imports), capped, so hunters
 *     get the dependency surface as context without it polluting the primary
 *     hunt set.
 *
 * Fully protocol-agnostic — it keys on the manifest file every acquisition
 * writes, not on any protocol's contract names. Gated behind the manifest's
 * presence: no manifest ⇒ caller falls back to its existing behavior.
 */

import { readdir, writeFile } from 'fs/promises';
import { type Dirent } from 'fs';
import { join, posix } from 'path';
import { z } from 'zod';
import {
  resolveScopeDeclaration,
  ScopeResolutionError,
  isContainedRegularFile,
  isRuntimeArtifactPath,
  readContainedTextFile,
  type ResolvedScope,
  type ScopePatternDiagnostic,
} from '../context/scope-resolver.js';
import { extractSolidityImportSpecifiers } from '../context/source-imports.js';

/** One acquisition-manifest entry: an in-scope deployed contract. */
export interface AcquisitionManifestEntry {
  contract: string;
  address: string;
  files?: number;
  /** Repo-relative (to the manifest's own dir) path of the entry source. */
  entry: string;
}

/** A discovered, parsed manifest plus the directory it lives in. */
export interface DiscoveredManifest {
  /** Directory containing the manifest (relative to the audit root, '' = root). */
  dirRel: string;
  /** Absolute path to the manifest file. */
  manifestPath: string;
  entries: AcquisitionManifestEntry[];
  /** A versioned producer manifest preserves exact source/evidence identities. */
  corpus?: AcquiredCorpusManifest;
}

export interface ManifestScopeResult {
  /** Whether any manifest was discovered. When false, callers fall back. */
  found: boolean;
  /** Discovered manifests (for logging / audit trail). */
  manifests: DiscoveredManifest[];
  /** Total in-scope contracts across all manifests (entry count). */
  contractCount: number;
  /**
   * PRIMARY hunt targets: audit-root-relative POSIX paths of entry sources
   * that exist on disk, de-duplicated, sorted, excluded-aware.
   */
  primaryFiles: string[];
  /**
   * EVIDENCE paths: audit-root-relative POSIX paths of the import closure of
   * the primary entries (deps), minus anything already primary, capped,
   * excluded-aware. These mirror the evidence-corpus handling — context, not
   * hunt targets.
   */
  evidenceFiles: string[];
  /** Unified authoritative resolution used by the repository access policy. */
  resolved: ResolvedScope | null;
}

/** Default cap on closure-derived evidence files (mirrors the orchestrator's
 * 160-file evidence cap so a deep dependency tree can't blow the budget). */
const DEFAULT_EVIDENCE_CAP = 160;

const MANIFEST_FILENAME = 'argus-acquisition.json';
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_BUILD_CONFIG_BYTES = 1024 * 1024;
const MAX_CLOSURE_SOURCE_BYTES = 2 * 1024 * 1024;
// Match the acquisition copy boundary; import-closure parsing has a smaller cap.
const MAX_CORPUS_SOURCE_BYTES = 4 * 1024 * 1024;

const literalCorpusPath = z.string().min(1).max(4096).refine((path) =>
  !/[\\\p{Cc}*?{}[\]()!]/u.test(path) &&
  path.split('/').every((part) => part.length > 0 && part !== '.' && part !== '..'),
'must be a literal normalized corpus-relative path');
const corpusFileIdentity = z.object({
  path: literalCorpusPath,
  sha256: z.string().regex(/^[a-f0-9]{64}$/u),
}).strict();
const acquiredCorpusManifestSchema = z.object({
  schemaVersion: z.literal(1),
  kind: z.literal('immunefi-corpus'),
  source: z.string().url().max(4096),
  primaryFiles: z.array(corpusFileIdentity).min(1).max(10_000),
  evidenceFiles: z.array(corpusFileIdentity).max(10_000),
}).strict().superRefine((manifest, context) => {
  const paths = [...manifest.primaryFiles, ...manifest.evidenceFiles].map((file) => file.path);
  if (new Set(paths).size !== paths.length) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'corpus files must have unique, disjoint roles' });
  }
});
type AcquiredCorpusManifest = z.infer<typeof acquiredCorpusManifestSchema>;

/** Persist scope at the generated corpus root so it is consumable on re-audit. */
export async function writeAcquiredCorpusManifest(
  rootPath: string,
  scope: { source: string; primaryFiles: string[]; evidenceFiles: string[] },
): Promise<void> {
  const identify = async (paths: string[]) => Promise.all([...paths].sort().map(async (path) => {
    literalCorpusPath.parse(path);
    const read = await readContainedTextFile(rootPath, path, { maxBytes: MAX_CORPUS_SOURCE_BYTES });
    if (!read.ok) throw new ScopeResolutionError('Cannot seal acquired corpus source identity');
    return { path, sha256: read.sha256 };
  }));
  const manifest = acquiredCorpusManifestSchema.parse({
    schemaVersion: 1,
    kind: 'immunefi-corpus',
    source: scope.source,
    primaryFiles: await identify(scope.primaryFiles),
    evidenceFiles: await identify(scope.evidenceFiles),
  });
  const content = JSON.stringify(manifest, null, 2);
  if (Buffer.byteLength(content, 'utf8') > MAX_MANIFEST_BYTES) {
    throw new ScopeResolutionError('Acquired corpus manifest exceeds the bounded manifest limit');
  }
  await writeFile(join(rootPath, MANIFEST_FILENAME), content, { encoding: 'utf8', flag: 'wx' });
}

/** Directories we never recurse into when resolving the import closure. */
const CLOSURE_SKIP_DIRS = new Set([
  'node_modules', '.git', 'out', 'artifacts', 'cache', 'dist', 'build', 'target',
]);

/** Type-guard for a single manifest entry. Tolerant of extra fields. */
function isManifestEntry(value: unknown): value is AcquisitionManifestEntry {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  return typeof v.entry === 'string' && v.entry.length > 0;
}

/** Parse a manifest file's bytes into entries.
 *
 * Fail-closed (roadmap Phase 1.1/1.2): a FOUND manifest is an authoritative
 * scope declaration, so malformed bytes (invalid JSON, non-array payload, an
 * EMPTY array, or an array with no usable entries) throw
 * {@link ScopeResolutionError} instead of degrading to a silent whole-repo
 * fallback. Individual entries missing `entry` are dropped (tolerant of
 * extra/partial fields); entries pointing at stale or escaping paths are
 * skipped later during resolution. */
function parseManifest(raw: string, manifestPath: string): Pick<DiscoveredManifest, 'entries' | 'corpus'> {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    throw new ScopeResolutionError(
      `Acquisition manifest ${manifestPath} is malformed (invalid JSON): ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (!Array.isArray(data)) {
    const corpus = acquiredCorpusManifestSchema.safeParse(data);
    if (corpus.success) {
      return {
        entries: corpus.data.primaryFiles.map(({ path }) => ({ contract: '', address: '', entry: path })),
        corpus: corpus.data,
      };
    }
    throw new ScopeResolutionError(
      `Acquisition manifest ${manifestPath} is malformed: expected legacy entries or a valid versioned corpus identity`,
    );
  }
  const entries = data.filter(isManifestEntry).map((e) => ({
    contract: typeof e.contract === 'string' ? e.contract : '',
    address: typeof e.address === 'string' ? e.address : '',
    files: typeof e.files === 'number' ? e.files : undefined,
    entry: e.entry,
  }));
  if (entries.length === 0) {
    // A found-but-empty manifest (`[]`, or an array where no entry has a
    // usable `entry` path) is indistinguishable from "no manifest" if we
    // silently skip it — that fails OPEN into whole-repo selection even
    // though an authoritative declaration exists on disk. Fail closed.
    throw new ScopeResolutionError(
      data.length === 0
        ? `Acquisition manifest ${manifestPath} is malformed: manifest is an empty array (found-but-empty manifests are not a valid scope declaration)`
        : `Acquisition manifest ${manifestPath} is malformed: no entry has a usable \`entry\` path`,
    );
  }
  return { entries };
}

/**
 * Discover acquisition manifests under the audit root: the root itself plus
 * every immediate subdirectory (the `*-deployed/` trees). We deliberately do
 * NOT recurse deeper — a manifest is written at the top of each materialized
 * tree, and a deep scan would risk picking up unrelated artifacts.
 */
export async function discoverManifests(rootPath: string): Promise<DiscoveredManifest[]> {
  const found: DiscoveredManifest[] = [];

  const tryDir = async (absDir: string, dirRel: string): Promise<void> => {
    const manifestPath = join(absDir, MANIFEST_FILENAME);
    // A discovered manifest is an authoritative scope declaration: unreadable
    // or malformed bytes fail closed (ScopeResolutionError propagates) rather
    // than silently falling back to broad whole-repo behavior.
    const manifestRead = await readContainedTextFile(absDir, MANIFEST_FILENAME, {
      maxBytes: MAX_MANIFEST_BYTES,
    });
    if (!manifestRead.ok) {
      if (manifestRead.reason === 'missing') return;
      throw new ScopeResolutionError(
        `Acquisition manifest ${manifestPath} exists but is not a safe bounded file: ${manifestRead.detail}`,
      );
    }
    const { entries, corpus } = parseManifest(manifestRead.content, manifestPath);
    if (entries.length > 0) {
      found.push({ dirRel, manifestPath, entries, ...(corpus ? { corpus } : {}) });
    }
  };

  // Root-level manifest.
  await tryDir(rootPath, '');
  // A generated corpus declares its complete role partition. Unrelated child
  // manifests cannot expand that saved declaration on a later audit.
  if (found[0]?.corpus) return found;

  // Immediate subdirectories.
  let entries: Dirent[] = [];
  try {
    entries = await readdir(rootPath, { withFileTypes: true });
  } catch {
    return found;
  }
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isDirectory()) continue;
    if (CLOSURE_SKIP_DIRS.has(entry.name) || isRuntimeArtifactPath(entry.name)) continue;
    await tryDir(join(rootPath, entry.name), entry.name);
  }

  return found;
}

/** Parse a foundry `remappings.txt` (or foundry.toml inline remappings) in a
 * tree directory into prefix→target pairs. Best-effort; missing file ⇒ []. */
async function loadRemappings(treeAbsDir: string): Promise<Array<{ from: string; to: string }>> {
  const remappings: Array<{ from: string; to: string }> = [];
  const addRemapping = (value: string): void => {
    const trimmed = value.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) return;
    remappings.push({ from: trimmed.slice(0, eq), to: trimmed.slice(eq + 1) });
  };

  const remappingsRead = await readContainedTextFile(treeAbsDir, 'remappings.txt', {
    maxBytes: MAX_BUILD_CONFIG_BYTES,
  });
  if (remappingsRead.ok) {
    for (const line of remappingsRead.content.split('\n')) {
      addRemapping(line);
    }
  }

  // Foundry also permits inline remappings in foundry.toml, commonly as a
  // single-line or multi-line array under [profile.default]. Keep this parser
  // deliberately narrow: only quoted array members are accepted, so unrelated
  // target-controlled TOML cannot become a path declaration accidentally.
  const foundryRead = await readContainedTextFile(treeAbsDir, 'foundry.toml', {
    maxBytes: MAX_BUILD_CONFIG_BYTES,
  });
  if (foundryRead.ok) {
    const arrays = foundryRead.content.matchAll(/\bremappings\s*=\s*\[([\s\S]*?)\]/g);
    for (const array of arrays) {
      const body = array[1];
      const quoted = body.matchAll(/(["'])(.*?)\1/g);
      for (const value of quoted) addRemapping(value[2]);
    }
  }

  // Exact duplicates are common when remappings.txt mirrors foundry.toml.
  const deduped = new Map(remappings.map((entry) => [`${entry.from}\0${entry.to}`, entry]));
  // Longest prefix first so the most specific remapping wins.
  return [...deduped.values()].sort((a, b) => b.from.length - a.from.length);
}

/**
 * Resolve a single import specifier (relative or remapped) to a tree-relative
 * POSIX path that exists on disk. Returns null when it can't be resolved.
 */
function resolveImportSpecifier(
  spec: string,
  fromTreeRelFile: string,
  treeAbsDir: string,
  remappings: Array<{ from: string; to: string }>,
): string | null {
  let candidateTreeRel: string | null = null;

  if (spec.startsWith('./') || spec.startsWith('../')) {
    // Relative to the importing file's directory.
    const fromDir = posix.dirname(fromTreeRelFile);
    candidateTreeRel = posix.normalize(posix.join(fromDir, spec));
  } else {
    // Try remappings (longest prefix already first).
    for (const { from, to } of remappings) {
      if (spec.startsWith(from)) {
        candidateTreeRel = posix.normalize(posix.join(to, spec.slice(from.length)));
        break;
      }
    }
    if (!candidateTreeRel) {
      // Bare path — try as tree-relative directly (some repos import "src/...").
      candidateTreeRel = posix.normalize(spec);
    }
  }

  if (!candidateTreeRel || candidateTreeRel.startsWith('..') || isRuntimeArtifactPath(candidateTreeRel)) return null;
  if (!isContainedRegularFile(treeAbsDir, candidateTreeRel)) return null;
  return candidateTreeRel.split('\\').join('/');
}

/**
 * Compute the transitive import closure of the given entry files within a
 * single tree. Returns tree-relative POSIX paths (excluding the entries
 * themselves). Capped and cycle-safe.
 */
async function computeImportClosure(
  entryTreeRelPaths: string[],
  treeAbsDir: string,
  cap: number,
): Promise<string[]> {
  const remappings = await loadRemappings(treeAbsDir);
  const seen = new Set<string>(entryTreeRelPaths);
  const closure = new Set<string>();
  const queue = [...entryTreeRelPaths];

  while (queue.length > 0 && closure.size < cap) {
    const current = queue.shift()!;
    const sourceRead = await readContainedTextFile(treeAbsDir, current, {
      maxBytes: MAX_CLOSURE_SOURCE_BYTES,
      allowContainedSymlinks: true,
    });
    if (!sourceRead.ok) continue;
    for (const spec of extractSolidityImportSpecifiers(sourceRead.content)) {
      const resolved = resolveImportSpecifier(spec, current, treeAbsDir, remappings);
      if (!resolved || seen.has(resolved)) continue;
      // Skip closure into build-artifact dirs (defensive — imports rarely
      // point there, but a flattened "out/" copy could).
      const firstSeg = resolved.split('/')[0];
      if (CLOSURE_SKIP_DIRS.has(firstSeg)) continue;
      seen.add(resolved);
      closure.add(resolved);
      queue.push(resolved);
      if (closure.size >= cap) break;
    }
  }

  return [...closure];
}

/** Join a tree-dir-relative path with its manifest dir into an audit-root
 * relative POSIX path. */
function toAuditRootRel(dirRel: string, treeRelPath: string): string {
  const joined = dirRel ? posix.join(dirRel.split('\\').join('/'), treeRelPath) : treeRelPath;
  return posix.normalize(joined);
}

function safeTreeRelativePath(value: string): string | null {
  if (!value || value.includes('\0')) return null;
  const slashPath = value.replace(/\\/g, '/');
  if (slashPath.startsWith('/')) return null;
  const normalized = posix.normalize(slashPath);
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) return null;
  return normalized;
}

/**
 * Resolve manifest-driven scope for an audit root.
 *
 * @param rootPath   Absolute audit root (the parent that may hold several trees).
 * @param excludedPaths  Audit-root-relative paths the caller has excluded.
 * @param opts.evidenceCap  Cap on closure-derived evidence files.
 */
export async function resolveManifestScope(
  rootPath: string,
  excludedPaths: Set<string> = new Set(),
  opts: { evidenceCap?: number; required?: boolean } = {},
): Promise<ManifestScopeResult> {
  const evidenceCap = opts.evidenceCap ?? DEFAULT_EVIDENCE_CAP;
  const manifests = await discoverManifests(rootPath);

  if (manifests.length === 0) {
    if (opts.required) {
      throw new ScopeResolutionError('Acquired targets require a valid acquisition manifest or explicit operator scope');
    }
    return { found: false, manifests: [], contractCount: 0, primaryFiles: [], evidenceFiles: [], resolved: null };
  }

  const declaredEntries: string[] = [];
  const adapterDiagnostics: ScopePatternDiagnostic[] = [];
  const evidence = new Set<string>();
  const contractCount = manifests.reduce((sum, manifest) => sum + manifest.entries.length, 0);

  // First resolve the complete manifest set through the same authoritative
  // resolver as every other declaration. This is deliberately global rather
  // than per-manifest: excluding one deployed tree remains valid when another
  // manifest still contributes primary targets, but excluding/staling the
  // entire authoritative set fails closed.
  for (const manifest of manifests) {
    if (manifest.corpus) {
      const directory = manifest.dirRel ? join(rootPath, manifest.dirRel) : rootPath;
      for (const file of [...manifest.corpus.primaryFiles, ...manifest.corpus.evidenceFiles]) {
        const read = await readContainedTextFile(directory, file.path, { maxBytes: MAX_CORPUS_SOURCE_BYTES });
        if (!read.ok || read.sha256 !== file.sha256) {
          throw new ScopeResolutionError('Acquired corpus source identity is missing, unsafe, or stale');
        }
      }
    }
    for (const entry of manifest.entries) {
      const entryTreeRel = safeTreeRelativePath(entry.entry);
      if (!entryTreeRel) {
        adapterDiagnostics.push({
          pattern: entry.entry,
          polarity: 'include',
          matches: [],
          status: 'unsafe',
          reason: `manifest entry escapes its acquisition tree (${manifest.manifestPath})`,
        });
        continue;
      }
      declaredEntries.push(toAuditRootRel(manifest.dirRel, entryTreeRel));
    }
  }

  const declaration = {
    source: manifests.map((manifest) => manifest.corpus
      ? `${manifest.manifestPath} (${manifest.corpus.source})` : manifest.manifestPath).join(', '),
    kind: 'acquisition-manifest' as const,
    platform: 'unknown' as const,
    includes: declaredEntries,
    excludes: [],
    authoritative: true,
  };
  const initialResolved = await resolveScopeDeclaration(rootPath, declaration, {
    callerExcludes: excludedPaths,
  });
  initialResolved.diagnostics.unshift(...adapterDiagnostics);
  const primary = new Set(initialResolved.primaryFiles);

  for (const manifest of manifests) {
    const treeAbsDir = manifest.dirRel ? join(rootPath, manifest.dirRel) : rootPath;
    const validEntryTreeRel: string[] = [];

    for (const entry of manifest.entries) {
      const entryTreeRel = safeTreeRelativePath(entry.entry);
      if (!entryTreeRel) continue;
      const auditRel = toAuditRootRel(manifest.dirRel, entryTreeRel);
      if (!primary.has(auditRel)) continue;
      validEntryTreeRel.push(entryTreeRel);
    }

    if (validEntryTreeRel.length === 0) continue;

    if (manifest.corpus) {
      // Explicit evidence is part of the saved contract, not a request to infer
      // a potentially broader import closure on a later run.
      for (const file of manifest.corpus.evidenceFiles) {
        const auditRel = toAuditRootRel(manifest.dirRel, file.path);
        if (!primary.has(auditRel) && !excludedPaths.has(auditRel)) evidence.add(auditRel);
      }
      continue;
    }

    // Remaining evidence budget shared across trees.
    const remaining = evidenceCap - evidence.size;
    if (remaining <= 0) continue;
    const closureTreeRel = await computeImportClosure(validEntryTreeRel, treeAbsDir, remaining);
    for (const treeRel of closureTreeRel) {
      const auditRel = toAuditRootRel(manifest.dirRel, treeRel);
      if (primary.has(auditRel) || excludedPaths.has(auditRel)) continue;
      evidence.add(auditRel);
      if (evidence.size >= evidenceCap) break;
    }
  }

  const resolved = await resolveScopeDeclaration(rootPath, {
    ...declaration,
    evidenceIncludes: [...evidence],
  }, { callerExcludes: excludedPaths });
  resolved.diagnostics.unshift(...adapterDiagnostics);

  return {
    found: true,
    manifests,
    contractCount,
    primaryFiles: resolved.primaryFiles,
    evidenceFiles: resolved.evidenceFiles,
    resolved,
  };
}

/** Helper used by the orchestrator's logging line. */
export function describeManifestScope(result: ManifestScopeResult): string {
  return `Acquisition manifest(s): ${result.contractCount} in-scope contracts → ${result.primaryFiles.length} entry source files (deps as evidence)`;
}
