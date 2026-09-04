/**
 * Unified scope resolution (roadmap Phase 1.1).
 *
 * Every scope source — caller globs, caller scope files, auto-detected
 * text/Markdown scope files, contest.json, acquisition manifests, Immunefi —
 * is reduced by an adapter to a {@link ScopeDeclaration} and resolved through
 * the single {@link resolveScopeDeclaration} pipeline below, so every format
 * gets IDENTICAL semantics:
 *
 *   - containment validation (normalized POSIX paths, traversal/absolute
 *     rejection, realpath-based symlink escape checks);
 *   - positive/negative glob expansion with exclusion subtraction;
 *   - primary-file classification (auditable code vs docs/config evidence);
 *   - per-pattern diagnostics (unmatched / unsafe / ambiguous / non-primary).
 *
 * Fail-closed rule: an AUTHORITATIVE declaration that is unreadable,
 * malformed, unsafe-only, or resolves to zero auditable primary files throws
 * {@link ScopeResolutionError} BEFORE recon — never a silent fallback to
 * whole-repository selection. Non-authoritative declarations resolve
 * best-effort and let the caller decide.
 */

import { createHash } from 'crypto';
import { constants, existsSync, realpathSync, statSync } from 'fs';
import { lstat, open, realpath, stat } from 'fs/promises';
import { isAbsolute, posix, relative, resolve, win32 } from 'path';
import { glob } from 'glob';
import { minimatch } from 'minimatch';

// ─── Types (roadmap §1.1) ────────────────────────────────────────────────────

export type ScopePlatform = 'code4rena' | 'sherlock' | 'codehawks' | 'immunefi' | 'unknown';

export type ScopeSourceKind =
  | 'caller-globs'
  | 'caller-file'
  | 'auto-text'
  | 'auto-markdown'
  | 'contest-json'
  | 'acquisition-manifest'
  | 'immunefi';

export interface ScopeDeclaration {
  source: string;
  kind: ScopeSourceKind;
  platform: ScopePlatform;
  includes: string[];
  /**
   * Paths mentioned by a declaration without enough section-level provenance
   * to authorize primary analysis. They are resolved with the same containment
   * and glob rules as `includes`, but are always classified as evidence even
   * when they name contract source.
   */
  evidenceIncludes?: string[];
  /** Evidence-only paths whose declaration provenance is ambiguous. */
  ambiguousIncludes?: string[];
  excludes: string[];
  authoritative: boolean;
}

export interface ScopePatternDiagnostic {
  pattern: string;
  polarity: 'include' | 'exclude';
  matches: string[];
  status: 'matched' | 'unmatched' | 'unsafe' | 'ambiguous' | 'non-primary';
  reason?: string;
}

export interface ResolvedScope {
  primaryFiles: string[];
  evidenceFiles: string[];
  excludedFiles: string[];
  declaration: ScopeDeclaration;
  diagnostics: ScopePatternDiagnostic[];
}

/**
 * Thrown when a scope declaration cannot be honored and continuing would
 * silently widen the audit beyond the declared boundary. Always a hard stop
 * before recon/model calls — never caught and downgraded to a fallback.
 */
export class ScopeResolutionError extends Error {
  readonly code = 'ARGUS_CONFIGURATION_ERROR';
  readonly declaration?: ScopeDeclaration;
  readonly diagnostics: ScopePatternDiagnostic[];

  constructor(
    message: string,
    opts: { declaration?: ScopeDeclaration; diagnostics?: ScopePatternDiagnostic[] } = {},
  ) {
    super(message);
    this.name = 'ScopeResolutionError';
    this.declaration = opts.declaration;
    this.diagnostics = opts.diagnostics ?? [];
  }
}

// ─── Shared repo-path / artifact helpers ─────────────────────────────────────
//
// Extracted from orchestrator-v2.ts / acquisition-manifest.ts so every scope
// adapter enforces the same containment and artifact rules (re-exported from
// orchestrator-v2 for existing callers).

/** Normalize a file selector and reject traversal outside the audited repository. */
export function normalizeContainedRepoPath(repoPath: string, value: string): string | null {
  // Reject absolute paths under BOTH platform semantics: a Win32 drive-letter
  // or UNC path on a POSIX host must not pass as a safe relative path (same
  // fix as canonical-claims' unsafe-citation check).
  if (!value || value.includes('\0') || isAbsolute(value) || win32.isAbsolute(value)) return null;
  const slashPath = value.replace(/\\/g, '/');
  const normalized = posix.normalize(slashPath);
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) return null;
  const root = resolve(repoPath);
  const candidate = resolve(root, normalized);
  const fromRoot = relative(root, candidate);
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
    return null;
  }
  return fromRoot.replace(/\\/g, '/');
}

/** True when `value` (repo-relative) is an existing regular file whose
 * REAL path stays inside the repo root — i.e. symlink escapes are rejected. */
export function isContainedRegularFile(repoPath: string, value: string): boolean {
  const normalized = normalizeContainedRepoPath(repoPath, value);
  if (!normalized) return false;
  try {
    const rootReal = realpathSync(repoPath);
    const candidateReal = realpathSync(resolve(repoPath, normalized));
    const fromRoot = relative(rootReal, candidateReal);
    if (fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
      return false;
    }
    return statSync(candidateReal).isFile();
  } catch {
    return false;
  }
}

/** Argus-owned runtime/output trees are never target source or supporting
 * evidence. Unlike vendored dependencies, an explicit scope declaration may
 * not opt these paths back in. Keep this list canonical so enumeration,
 * scope resolution, context expansion, and cache discovery agree. */
export const RUNTIME_ARTIFACT_GLOBS = [
  '**/.argus-runtime/**',
  '**/manual-run/**',
  '**/reports/**',
  '**/data/memory/**',
] as const;

/** True when a repository-relative path is inside an Argus runtime/output
 * tree. Matching is segment-aware and works for nested acquired trees too. */
export function isRuntimeArtifactPath(path: string): boolean {
  const segments = path
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '')
    .split('/')
    .filter(Boolean);
  if (segments.some((segment) =>
    segment === '.argus-runtime' || segment === 'manual-run' || segment === 'reports'
  )) return true;
  return segments.some((segment, index) => segment === 'data' && segments[index + 1] === 'memory');
}

export type ContainedTextReadFailureReason =
  | 'unsafe'
  | 'runtime-artifact'
  | 'missing'
  | 'not-file'
  | 'too-large'
  | 'changed'
  | 'unreadable';

export type ContainedTextReadResult =
  | {
      ok: true;
      path: string;
      realPath: string;
      content: string;
      bytes: number;
      sha256: string;
    }
  | {
      ok: false;
      path: string;
      reason: ContainedTextReadFailureReason;
      detail: string;
      size?: number;
    };

/**
 * Read a bounded UTF-8 text file through the repository authorization
 * boundary. Authoritative/control-file callers get a no-symlink-components
 * policy by default; callers materializing derived source dependencies must
 * opt into contained symlinks explicitly. The descriptor is opened with
 * O_NOFOLLOW where supported, fstat'ed before and after reading, and read only
 * up to `maxBytes + 1`, so path swaps and file growth cannot turn a size check
 * into an unbounded or misattributed read.
 */
export async function readContainedTextFile(
  repoPath: string,
  value: string,
  options: {
    maxBytes: number;
    allowRuntimeArtifacts?: boolean;
    allowContainedSymlinks?: boolean;
  },
): Promise<ContainedTextReadResult> {
  const normalized = normalizeContainedRepoPath(repoPath, value);
  if (!normalized) {
    return { ok: false, path: value, reason: 'unsafe', detail: 'path is absolute, traverses outside the repository, or contains a NUL byte' };
  }
  if (!options.allowRuntimeArtifacts && isRuntimeArtifactPath(normalized)) {
    return { ok: false, path: normalized, reason: 'runtime-artifact', detail: 'path is inside an Argus runtime/output tree' };
  }
  const maxBytes = Math.floor(options.maxBytes);
  if (!Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new RangeError(`maxBytes must be a finite non-negative integer, got ${options.maxBytes}`);
  }

  let rootReal: string;
  let candidateReal: string;
  try {
    rootReal = await realpath(repoPath);
    if (!options.allowContainedSymlinks) {
      let cursor = rootReal;
      for (const segment of normalized.split('/')) {
        cursor = resolve(cursor, segment);
        if ((await lstat(cursor)).isSymbolicLink()) {
          return {
            ok: false,
            path: normalized,
            reason: 'unsafe',
            detail: 'authoritative/control-file reads do not permit symlink path components',
          };
        }
      }
    }
    candidateReal = await realpath(resolve(repoPath, normalized));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return {
      ok: false,
      path: normalized,
      reason: code === 'ENOENT' ? 'missing' : 'unreadable',
      detail: error instanceof Error ? error.message : String(error),
    };
  }

  const fromRoot = relative(rootReal, candidateReal);
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
    return { ok: false, path: normalized, reason: 'unsafe', detail: 'real path escapes the repository root' };
  }

  let handle;
  try {
    const noFollow = typeof constants.O_NOFOLLOW === 'number' ? constants.O_NOFOLLOW : 0;
    handle = await open(candidateReal, constants.O_RDONLY | noFollow);
    const info = await handle.stat();
    if (!info.isFile()) {
      return { ok: false, path: normalized, reason: 'not-file', detail: 'path is not a regular file' };
    }
    if (info.size > maxBytes) {
      return {
        ok: false,
        path: normalized,
        reason: 'too-large',
        detail: `file is ${info.size} bytes; limit is ${maxBytes}`,
        size: info.size,
      };
    }

    const buffer = Buffer.alloc(maxBytes + 1);
    let bytes = 0;
    while (bytes < buffer.length) {
      const result = await handle.read(buffer, bytes, buffer.length - bytes, null);
      if (result.bytesRead === 0) break;
      bytes += result.bytesRead;
    }
    if (bytes > maxBytes) {
      return {
        ok: false,
        path: normalized,
        reason: 'too-large',
        detail: `file grew beyond the ${maxBytes}-byte limit while being read`,
        size: bytes,
      };
    }
    const finalInfo = await handle.stat();
    let finalPathReal: string;
    let finalPathInfo;
    try {
      finalPathReal = await realpath(resolve(repoPath, normalized));
      finalPathInfo = await stat(finalPathReal);
    } catch (error) {
      return {
        ok: false,
        path: normalized,
        reason: 'changed',
        detail: `path changed or disappeared while being read: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    if (
      !finalInfo.isFile() ||
      finalInfo.dev !== info.dev ||
      finalInfo.ino !== info.ino ||
      finalInfo.size !== info.size ||
      finalInfo.mtimeMs !== info.mtimeMs ||
      finalInfo.ctimeMs !== info.ctimeMs ||
      finalPathReal !== candidateReal ||
      finalPathInfo.dev !== info.dev ||
      finalPathInfo.ino !== info.ino
    ) {
      return {
        ok: false,
        path: normalized,
        reason: 'changed',
        detail: 'file identity or metadata changed while being read',
      };
    }
    const materialized = buffer.subarray(0, bytes);
    return {
      ok: true,
      path: normalized,
      realPath: candidateReal,
      content: materialized.toString('utf8'),
      bytes,
      sha256: createHash('sha256').update(materialized).digest('hex'),
    };
  } catch (error) {
    return {
      ok: false,
      path: normalized,
      reason: 'unreadable',
      detail: error instanceof Error ? error.message : String(error),
    };
  } finally {
    await handle?.close().catch(() => {});
  }
}

/**
 * Build-artifact / vendored-dependency glob ignores.
 *
 * Used as glob `ignore` patterns and as a path predicate so an explicit
 * file list can be reduced to its in-scope subset. NOT applied to a caller's
 * explicit `--exclude` (the caller's intent is authoritative there), and an
 * ignore is dropped per-pattern when an EXPLICIT declaration names that
 * directory directly (see {@link ignoreGlobsForPattern}).
 */
export const BUILD_ARTIFACT_GLOBS = [
  '**/node_modules/**', '**/.git/**', '**/dist/**', '**/build/**', '**/target/**',
  '**/out/**', '**/lib/**', '**/artifacts/**', '**/cache/**',
];

/** Scope-source kinds that represent an EXPLICIT operator/authoritative
 * declaration (as opposed to auto-discovered repo files). Only explicit
 * declarations may override build-artifact ignores by naming the directory
 * directly — auto-detection never gets that trust. */
const EXPLICIT_SCOPE_KINDS: ReadonlySet<ScopeSourceKind> = new Set([
  'caller-globs',
  'caller-file',
  'contest-json',
  'acquisition-manifest',
  'immunefi',
]);

/**
 * True when the scope-source kind is an EXPLICIT operator/authoritative
 * declaration (as opposed to auto-discovered repo files). Only explicit
 * declarations may override categorical build-artifact/test-path rejection.
 */
export function isExplicitScopeKind(kind: ScopeSourceKind | undefined): boolean {
  return kind !== undefined && EXPLICIT_SCOPE_KINDS.has(kind);
}

/**
 * Compute the glob ignore list for one include/exclude pattern.
 *
 * Default: all {@link BUILD_ARTIFACT_GLOBS}. But when an EXPLICIT declaration
 * (operator scope file, caller globs, contest.json, manifest, Immunefi)
 * names an artifact directory DIRECTLY — as a literal path segment, e.g.
 * `lib/forge-std/src/Script.sol` or a `lib/` glob — that directory's ignore
 * is dropped for this pattern. An explicit declaration is the operator's
 * statement of authorization; categorically dropping `lib/` trees would
 * silently rewrite it. Auto-detected declarations keep the full ignore list.
 */
export function ignoreGlobsForPattern(
  pattern: string,
  declarationKind: ScopeSourceKind,
): string[] {
  if (!EXPLICIT_SCOPE_KINDS.has(declarationKind)) {
    return [...RUNTIME_ARTIFACT_GLOBS, ...BUILD_ARTIFACT_GLOBS];
  }
  const segments = pattern.split('/').filter((s) => s.length > 0);
  return [...RUNTIME_ARTIFACT_GLOBS, ...BUILD_ARTIFACT_GLOBS.filter((ignore) => {
    const dirName = /^\*\*\/(.+)\/\*\*$/.exec(ignore)?.[1];
    // Only a literal (non-glob) segment counts as "named directly".
    return !(dirName && segments.some((seg) => seg === dirName));
  })];
}

/** Embedded-dependency path markers — a `.sol` whose path contains any of
 * these is a vendored copy (e.g. inside a verified-source tree) and belongs
 * in evidence, not the primary hunt set. */
export const EMBEDDED_DEPENDENCY_MARKERS = [
  '/solady/', '/openzeppelin/', '/openzeppelin-contracts/', '/forge-std/',
  '/solmate/', '/uma/', '/@openzeppelin/', '/@solady/',
];

/** True when a repo-relative path is a build artifact, vendored dep, or an
 * embedded-dependency tree — i.e. not a primary in-scope source file. */
export function isBuildArtifactOrDependencyPath(path: string): boolean {
  if (isRuntimeArtifactPath(path)) return true;
  const norm = '/' + path.replace(/\\/g, '/').replace(/^\/+/, '');
  if (/\/(node_modules|out|lib|artifacts|cache|dist|build|target)\//.test(norm)) return true;
  if (EMBEDDED_DEPENDENCY_MARKERS.some((m) => norm.includes(m))) return true;
  // import-prefix dirs like `@openzeppelin/...` at any depth.
  if (/\/@[^/]+\//.test(norm)) return true;
  return false;
}

/** Extensions that count as auditable smart-contract source (primary files). */
const CODE_FILE_EXTENSIONS = ['.sol', '.rs', '.vy'];

/** True when a path is auditable contract source (vs docs/config evidence). */
export function isPrimaryCodeFile(path: string): boolean {
  return CODE_FILE_EXTENSIONS.some((ext) => path.endsWith(ext));
}

/** Path segments that identify non-production source. These files may be
 * useful evidence, but must not silently become primary audit material in a
 * whole-repository audit merely because a hunter cited them. */
const NON_PRODUCTION_SOURCE_SEGMENTS = new Set([
  'test', 'tests', 'spec', 'specs',
  'mock', 'mocks', 'fixture', 'fixtures',
  'external', 'node_modules', 'lib', 'forge-std',
  'build', 'artifacts', 'cache', 'cache_forge', 'dist', '.next', 'out',
  'target', 'typechain', 'typechain-types',
]);

/** True when a source path is categorically evidence/non-production. */
export function isCategoricallyNonProductionSourcePath(path: string): boolean {
  const normalized = path.replace(/\\/g, '/');
  if (isBuildArtifactOrDependencyPath(normalized)) return true;
  return normalized
    .split('/')
    .filter(Boolean)
    .some((segment) => NON_PRODUCTION_SOURCE_SEGMENTS.has(segment.toLowerCase()));
}

const ARTIFACT_OR_DEPENDENCY_SEGMENTS = new Set([
  'node_modules', 'out', 'lib', 'artifacts', 'cache', 'dist', 'build', 'target',
  'solady', 'openzeppelin', 'openzeppelin-contracts', 'forge-std', 'solmate', 'uma',
]);

function explicitPatternAuthorizesDependency(
  rawPattern: string,
  matchedPath: string,
  kind: ScopeSourceKind,
): boolean {
  if (!isExplicitScopeKind(kind)) return false;
  const declaredSegments = new Set(
    rawPattern.replace(/\\/g, '/').split('/').filter((segment) => segment && !hasGlobMagic(segment)),
  );
  return matchedPath.replace(/\\/g, '/').split('/').some((segment) =>
    (ARTIFACT_OR_DEPENDENCY_SEGMENTS.has(segment) || segment.startsWith('@')) &&
    declaredSegments.has(segment),
  );
}

// ─── The one resolver ────────────────────────────────────────────────────────

function hasGlobMagic(pattern: string): boolean {
  return /[*?[\]{}]/.test(pattern);
}

/**
 * Resolve a scope declaration against a repository root.
 *
 * Exact paths are matched exactly — a missing exact path is NEVER silently
 * re-anchored across monorepo subtrees (it becomes an `unmatched`
 * diagnostic). Patterns escaping the audit root (traversal, absolute paths,
 * symlink escapes) become `unsafe` diagnostics and are dropped.
 *
 * @throws {ScopeResolutionError} when an authoritative declaration resolves
 *         to zero auditable primary files (no match, only docs/config, or
 *         only unsafe patterns) — fail closed, never fall back to whole-repo.
 */
export async function resolveScopeDeclaration(
  repoPath: string,
  declaration: ScopeDeclaration,
  opts: { callerExcludes?: Iterable<string>; availableFiles?: ReadonlySet<string> } = {},
): Promise<ResolvedScope> {
  const diagnostics: ScopePatternDiagnostic[] = [];

  const expandPatterns = async (
    patterns: string[],
    polarity: 'include' | 'exclude',
    evidenceStatus: 'matched' | 'ambiguous' | null = null,
  ): Promise<{ codeFiles: Set<string>; otherFiles: Set<string> }> => {
    const codeFiles = new Set<string>();
    const otherFiles = new Set<string>();

    for (const rawPattern of patterns) {
      const pattern = normalizeContainedRepoPath(repoPath, rawPattern);
      if (!pattern) {
        diagnostics.push({
          pattern: rawPattern,
          polarity,
          matches: [],
          status: 'unsafe',
          reason: 'path escapes the audit root (absolute path, traversal, or NUL byte)',
        });
        continue;
      }
      if (isRuntimeArtifactPath(pattern)) {
        diagnostics.push({
          pattern: rawPattern,
          polarity,
          matches: [],
          status: 'unsafe',
          reason: 'path is inside an Argus runtime/output tree and is never auditable input',
        });
        continue;
      }

      let matches: string[];
      if (hasGlobMagic(pattern)) {
        if (opts.availableFiles) {
          matches = [...opts.availableFiles].filter((candidate) =>
            !isRuntimeArtifactPath(candidate) && minimatch(candidate, pattern, { dot: false }),
          );
        } else {
          const globbed = await glob(pattern, {
            cwd: repoPath,
            nodir: true,
            dot: false,
            ignore: ignoreGlobsForPattern(pattern, declaration.kind),
            posix: true,
          });
          // Re-validate every match: realpath containment rejects symlink escapes.
          matches = globbed.filter((m) => !isRuntimeArtifactPath(m) && isContainedRegularFile(repoPath, m));
        }
      } else if (opts.availableFiles?.has(pattern) || (!opts.availableFiles && isContainedRegularFile(repoPath, pattern))) {
        matches = [pattern];
      } else if (!opts.availableFiles && existsSync(resolve(repoPath, pattern))) {
        // Exists lexically but fails realpath containment / regular-file check.
        diagnostics.push({
          pattern: rawPattern,
          polarity,
          matches: [],
          status: 'unsafe',
          reason: 'resolves through a symlink escaping the audit root or is not a regular file',
        });
        continue;
      } else {
        // No silent re-anchoring (`**/${pattern}`) across monorepo subtrees and
        // no keep-and-warn: unmatched exact paths are diagnostics, not files.
        diagnostics.push({
          pattern: rawPattern,
          polarity,
          matches: [],
          status: 'unmatched',
          reason: 'not found on disk (exact paths are not re-anchored)',
        });
        continue;
      }

      const forceEvidence = evidenceStatus !== null;
      const isPrimaryMatch = (match: string): boolean =>
        !forceEvidence &&
        isPrimaryCodeFile(match) &&
        (
          !isBuildArtifactOrDependencyPath(match) ||
          explicitPatternAuthorizesDependency(rawPattern, match, declaration.kind)
        );
      const codeMatches = matches.filter(isPrimaryMatch);
      for (const m of matches) {
        (isPrimaryMatch(m) ? codeFiles : otherFiles).add(m);
      }
      diagnostics.push({
        pattern: rawPattern,
        polarity,
        matches,
        status: forceEvidence
          ? evidenceStatus
          : polarity === 'include' && matches.length > 0 && codeMatches.length === 0
            ? 'non-primary'
            : 'matched',
        ...(evidenceStatus === 'ambiguous'
          ? { reason: 'path lacks authoritative in-scope section provenance; authorized as supporting evidence only' }
          : polarity === 'include' && matches.length > 0 && codeMatches.length === 0
          ? { reason: 'matched only documentation, configuration, runtime, or dependency evidence (no auditable primary source)' }
          : {}),
      });
    }

    return { codeFiles, otherFiles };
  };

  const included = await expandPatterns(declaration.includes, 'include');
  const evidenceIncluded = await expandPatterns(declaration.evidenceIncludes ?? [], 'include', 'matched');
  const ambiguousIncluded = await expandPatterns(declaration.ambiguousIncludes ?? [], 'include', 'ambiguous');
  const excluded = await expandPatterns(declaration.excludes, 'exclude');
  const callerExcluded = await expandPatterns([...opts.callerExcludes ?? []], 'exclude');

  const excludedFiles = new Set<string>([
    ...excluded.codeFiles,
    ...excluded.otherFiles,
    ...callerExcluded.codeFiles,
    ...callerExcluded.otherFiles,
  ]);

  const primaryFiles = [...included.codeFiles].filter((f) => !excludedFiles.has(f)).sort();
  const evidenceFiles = [...new Set([
    ...included.otherFiles,
    ...evidenceIncluded.otherFiles,
    ...ambiguousIncluded.otherFiles,
  ])]
    .filter((f) => !excludedFiles.has(f))
    .sort();

  if (declaration.authoritative && primaryFiles.length === 0) {
    const includes = declaration.includes.length > 0 ? declaration.includes.join(', ') : '<none>';
    const excludes = declaration.excludes.length > 0
      ? `\nNegated patterns: ${declaration.excludes.join(', ')}`
      : '';
    const unsafeCount = diagnostics.filter((d) => d.polarity === 'include' && d.status === 'unsafe').length;
    const nonPrimaryCount = diagnostics.filter((d) => d.status === 'non-primary').length;
    let reason: string;
    if (unsafeCount > 0 && included.codeFiles.size === 0 && included.otherFiles.size === 0) {
      reason = `Scope declaration from ${declaration.source} contained no safe repository-relative paths; refusing whole-repository fallback.`;
    } else if (included.codeFiles.size === 0 && nonPrimaryCount > 0) {
      reason = `Scope declaration from ${declaration.source} resolved only documentation/configuration files (no auditable source); refusing whole-repository fallback.`;
    } else {
      reason = `Scope declaration from ${declaration.source} resolved zero primary files; refusing whole-repository fallback.`;
    }
    throw new ScopeResolutionError(
      `${reason}\nPositive patterns: ${includes}${excludes}`,
      { declaration, diagnostics },
    );
  }

  return {
    primaryFiles,
    evidenceFiles,
    excludedFiles: [...excludedFiles].sort(),
    declaration,
    diagnostics,
  };
}
