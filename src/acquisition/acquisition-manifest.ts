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

import { readFile, readdir } from 'fs/promises';
import { existsSync, realpathSync, statSync, type Dirent } from 'fs';
import { isAbsolute, join, posix, relative } from 'path';
import { ScopeResolutionError } from '../context/scope-resolver.js';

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
}

/** Default cap on closure-derived evidence files (mirrors the orchestrator's
 * 160-file evidence cap so a deep dependency tree can't blow the budget). */
const DEFAULT_EVIDENCE_CAP = 160;

const MANIFEST_FILENAME = 'argus-acquisition.json';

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
function parseManifest(raw: string, manifestPath: string): AcquisitionManifestEntry[] {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    throw new ScopeResolutionError(
      `Acquisition manifest ${manifestPath} is malformed (invalid JSON): ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (!Array.isArray(data)) {
    throw new ScopeResolutionError(
      `Acquisition manifest ${manifestPath} is malformed: expected a JSON array of {contract, address, entry} entries`,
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
  return entries;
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
    if (!existsSync(manifestPath)) return;
    // A discovered manifest is an authoritative scope declaration: unreadable
    // or malformed bytes fail closed (ScopeResolutionError propagates) rather
    // than silently falling back to broad whole-repo behavior.
    let raw: string;
    try {
      raw = await readFile(manifestPath, 'utf-8');
    } catch (e) {
      throw new ScopeResolutionError(
        `Acquisition manifest ${manifestPath} exists but is unreadable: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    const entries = parseManifest(raw, manifestPath);
    if (entries.length > 0) {
      found.push({ dirRel, manifestPath, entries });
    }
  };

  // Root-level manifest.
  await tryDir(rootPath, '');

  // Immediate subdirectories.
  let entries: Dirent[] = [];
  try {
    entries = await readdir(rootPath, { withFileTypes: true });
  } catch {
    return found;
  }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (CLOSURE_SKIP_DIRS.has(entry.name)) continue;
    await tryDir(join(rootPath, entry.name), entry.name);
  }

  return found;
}

/** Parse a foundry `remappings.txt` (or foundry.toml inline remappings) in a
 * tree directory into prefix→target pairs. Best-effort; missing file ⇒ []. */
async function loadRemappings(treeAbsDir: string): Promise<Array<{ from: string; to: string }>> {
  const remappings: Array<{ from: string; to: string }> = [];
  const remapPath = join(treeAbsDir, 'remappings.txt');
  if (existsSync(remapPath)) {
    try {
      const raw = await readFile(remapPath, 'utf-8');
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq <= 0) continue;
        remappings.push({ from: trimmed.slice(0, eq), to: trimmed.slice(eq + 1) });
      }
    } catch {
      // ignore
    }
  }
  // Longest prefix first so the most specific remapping wins.
  remappings.sort((a, b) => b.from.length - a.from.length);
  return remappings;
}

/** Extract import target specifiers from Solidity source. */
function extractSolidityImports(content: string): string[] {
  const imports: string[] = [];
  const re = /import\s+(?:{[^}]*}\s+from\s+)?["']([^"']+)["']/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    imports.push(m[1]);
  }
  return imports;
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

  if (!candidateTreeRel || candidateTreeRel.startsWith('..')) return null;
  const abs = join(treeAbsDir, candidateTreeRel);
  if (!existsSync(abs)) return null;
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
    const abs = join(treeAbsDir, current);
    let content: string;
    try {
      content = await readFile(abs, 'utf-8');
    } catch {
      continue;
    }
    for (const spec of extractSolidityImports(content)) {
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

function isContainedRegularFile(rootPath: string, candidatePath: string): boolean {
  try {
    const rootReal = realpathSync(rootPath);
    const candidateReal = realpathSync(candidatePath);
    const fromRoot = relative(rootReal, candidateReal);
    if (fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
      return false;
    }
    return statSync(candidateReal).isFile();
  } catch {
    return false;
  }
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
  opts: { evidenceCap?: number } = {},
): Promise<ManifestScopeResult> {
  const evidenceCap = opts.evidenceCap ?? DEFAULT_EVIDENCE_CAP;
  const manifests = await discoverManifests(rootPath);

  if (manifests.length === 0) {
    return { found: false, manifests: [], contractCount: 0, primaryFiles: [], evidenceFiles: [] };
  }

  const primary = new Set<string>();
  const evidence = new Set<string>();
  let contractCount = 0;

  for (const manifest of manifests) {
    const treeAbsDir = manifest.dirRel ? join(rootPath, manifest.dirRel) : rootPath;
    const validEntryTreeRel: string[] = [];

    for (const entry of manifest.entries) {
      contractCount++;
      const entryTreeRel = safeTreeRelativePath(entry.entry);
      if (!entryTreeRel) continue;
      const entryAbs = join(treeAbsDir, entryTreeRel);
      if (!isContainedRegularFile(treeAbsDir, entryAbs)) continue; // stale/escaping entry — skip
      const auditRel = toAuditRootRel(manifest.dirRel, entryTreeRel);
      if (excludedPaths.has(auditRel)) continue;
      primary.add(auditRel);
      validEntryTreeRel.push(entryTreeRel);
    }

    if (validEntryTreeRel.length === 0) continue;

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

  return {
    found: true,
    manifests,
    contractCount,
    primaryFiles: [...primary].sort(),
    evidenceFiles: [...evidence].sort(),
  };
}

/** Helper used by the orchestrator's logging line. */
export function describeManifestScope(result: ManifestScopeResult): string {
  return `Acquisition manifest(s): ${result.contractCount} in-scope contracts → ${result.primaryFiles.length} entry source files (deps as evidence)`;
}
