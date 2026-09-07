import { realpath, stat } from 'fs/promises';
import { createHash } from 'node:crypto';
import { basename, isAbsolute, join, relative, resolve, sep } from 'path';
import { minimatch } from 'minimatch';
import type { ToolDefinition, ToolResult } from '../providers/types.js';
import {
  classifyPolicyPath,
  isPolicyReadAllowed,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';
import { ripgrepTypeGlobs } from './ripgrep.js';
import {
  sanitizeInspectionPath,
  type TargetInspectionBroker,
} from '../inspection/target-inspection.js';
import {
  getInspectionSession, validateInspectionSession, type InspectionSession,
} from '../inspection/inspection-session.js';

const DEFAULT_GREP_LIMIT = 250;
const DEFAULT_GLOB_LIMIT = 100;
const MAX_READ_LINES = 2_000;
const MAX_READ_BYTES = 256 * 1024;
const MAX_STRUCTURED_SEARCH_FILES = 10_000;

function textResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }] };
}

function errorResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }], isError: true };
}

function recoveryKey(...identity: unknown[]): string {
  return createHash('sha256').update(JSON.stringify(identity)).digest('hex');
}

function queryRecovery(result: ToolResult, key: string): ToolResult {
  return { ...result, inspectionRecovery: { key, state: result.isError ? 'retry' : 'resolved' } };
}

function resolveToolPath(cwd: string, inputPath: string | undefined): string {
  const target = inputPath && inputPath.trim().length > 0 ? inputPath : cwd;
  return isAbsolute(target) ? target : resolve(cwd, target);
}

async function realpathIfExists(path: string): Promise<string> {
  try {
    return await realpath(path);
  } catch {
    return resolve(path);
  }
}

function isWithinDirectory(child: string, parent: string): boolean {
  const normalizedChild = resolve(child);
  const normalizedParent = resolve(parent);
  return normalizedChild === normalizedParent || normalizedChild.startsWith(normalizedParent + sep);
}

async function resolveRepoBoundedPath(
  cwd: string,
  inputPath: string | undefined,
): Promise<{ ok: true; fullPath: string; repoRoot: string } | { ok: false; error: ToolResult }> {
  const repoRoot = await realpathIfExists(cwd);
  const requestedPath = resolveToolPath(repoRoot, inputPath);
  const fullPath = await realpathIfExists(requestedPath);

  if (!isWithinDirectory(fullPath, repoRoot)) {
    const displayPath = inputPath && inputPath.trim().length > 0 ? inputPath : cwd;
    return {
      ok: false,
      error: errorResult(
        `Path escapes audited repository: ${displayPath}. File tools are restricted to ${repoRoot}`,
      ),
    };
  }

  return { ok: true, fullPath, repoRoot };
}

function parseNumberArg(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

// ─── Scope enforcement (roadmap §1.3) ────────────────────────────────────────

function toRepoRelativePosix(repoRoot: string, fullPath: string): string {
  return relative(repoRoot, fullPath).split(sep).join('/');
}

/**
 * Policy gate for a single repo-relative path. Returns an error ToolResult
 * when the path is denied (excluded, or undeclared under a declared scope),
 * null when the read is allowed.
 */
function policyDenyResult(
  policy: RepositoryAccessPolicy,
  relPath: string,
): ToolResult | null {
  const cls = classifyPolicyPath(policy, relPath);
  if (cls === 'excluded') {
    return errorResult(
      `Path is excluded from the audit scope: ${relPath}. The scope declaration or caller exclusions forbid reading it.`,
    );
  }
  if (cls === 'undeclared' && policy.scoped) {
    return errorResult(
      `Path is not declared in the audit scope: ${relPath}. File tools are restricted to the declared primary and evidence files.`,
    );
  }
  return null;
}

function isInstructionFile(path: string): boolean {
  return basename(path).toLowerCase() === 'agents.md';
}

// ─── Traversal-constrained scoped search (roadmap §1.3, hardened) ────────────
//
// Result-level filtering alone is NOT sufficient enforcement: running
// ripgrep from the repo root and dropping denied lines afterwards still
// OPENS every excluded/undeclared file (content read) and enumerates every
// denied path. Under a scoped policy the search is therefore constrained
// BEFORE traversal: the candidate set is the policy's allowed files
// (primary ∪ evidence minus excluded) intersected with the requested search
// path, and ripgrep receives those files as EXPLICIT targets — it never
// walks the tree, so an excluded file is never opened or enumerated.
//
// Residuals, documented:
//   - ripgrep applies neither `--glob` nor `--type` filters to explicit file
//     targets, so both are applied in-process against the candidate set
//     (gitignore-style: a glob with a path separator is anchored at the
//     search root, one without matches the basename at any depth).
//   - repo .gitignore/.ignore rules are NOT consulted in scoped mode: the
//     scope declaration is authoritative over repo-level ignore rules.
//   - under an UNSCOPED policy (whole-repo audit) traversal still happens,
//     but excluded paths are pruned up front via `!` ignore globs so rg
//     never opens them either.

/** Allowed (readable) repo-relative file paths under a scoped policy. */
function scopedAllowedFiles(policy: RepositoryAccessPolicy): string[] {
  return [...policy.primary, ...policy.evidence]
    .filter((path) => !policy.excluded.has(path) && !isInstructionFile(path))
    .sort();
}

/**
 * Match a user-supplied glob against a path RELATIVE to the search root,
 * following ripgrep/gitignore semantics: a pattern containing a path
 * separator is anchored at the search root; one without matches the
 * basename at any depth.
 */
function matchSearchGlob(globPattern: string, relToSearch: string): boolean {
  const options = { dot: true };
  if (globPattern.includes('/')) {
    return minimatch(relToSearch, globPattern, options);
  }
  return minimatch(basename(relToSearch), globPattern, options);
}

/**
 * Compute the absolute candidate files for a scoped search: allowed policy
 * files under `searchPath`, filtered by the user's `glob` / `type` args.
 * Returns an error ToolResult for an unknown `--type` name (mirrors rg).
 */
async function scopedSearchCandidates(
  policy: RepositoryAccessPolicy,
  repoRoot: string,
  searchPath: string,
  globPattern?: string,
  type?: string,
): Promise<{ ok: true; files: string[] } | { ok: false; error: ToolResult }> {
  let typeGlobs: string[] | null = null;
  if (type) {
    const types = await ripgrepTypeGlobs();
    typeGlobs = types.get(type) ?? null;
    if (!typeGlobs) {
      return { ok: false, error: errorResult(`Error searching files: rg: unrecognized file type: ${type}`) };
    }
  }

  const files: string[] = [];
  for (const rel of scopedAllowedFiles(policy)) {
    const abs = join(repoRoot, ...rel.split('/'));
    if (abs !== searchPath && !isWithinDirectory(abs, searchPath)) continue;
    const relToSearch = relative(searchPath, abs).split(sep).join('/') || basename(abs);
    if (globPattern && !matchSearchGlob(globPattern, relToSearch)) continue;
    if (typeGlobs && !typeGlobs.some((g) => matchSearchGlob(g, relToSearch))) continue;
    files.push(abs);
  }
  return { ok: true, files };
}

async function unscopedDirectorySearchCandidates(
  repoRoot: string,
  searchPath: string,
  inspection: TargetInspectionBroker,
  globPattern?: string,
  type?: string,
): Promise<{ ok: true; files: string[] } | { ok: false; error: ToolResult }> {
  let typeGlobs: string[] | null = null;
  if (type) {
    const types = await ripgrepTypeGlobs();
    typeGlobs = types.get(type) ?? null;
    if (!typeGlobs) {
      return { ok: false, error: errorResult(`Error searching files: rg: unrecognized file type: ${type}`) };
    }
  }
  const relativeDir = relative(repoRoot, searchPath).split(sep).join('/') || '.';
  const discovered = await inspection.inspect({
    operation: 'enumerate',
    rootId: 'repo',
    relativeDir,
    recursive: true,
    maxEntries: MAX_STRUCTURED_SEARCH_FILES,
  });
  if (discovered.status !== 'ok' || discovered.omitted) {
    return {
      ok: false,
      error: errorResult(
        discovered.omitted?.reason === 'entry_limit'
          ? `Structured search file set exceeds ${MAX_STRUCTURED_SEARCH_FILES}; provide a narrower explicit source directory, glob, or type.`
          : `Structured search inventory ${discovered.status}; provide a narrower explicit source directory.`,
      ),
    };
  }
  const files = (discovered.entries ?? []).map((entry) => join(repoRoot, ...entry.split('/'))).filter((file) => {
    if (isInstructionFile(file)) return false;
    const relToSearch = relative(searchPath, file).split(sep).join('/') || basename(file);
    if (globPattern && !matchSearchGlob(globPattern, relToSearch)) return false;
    if (typeGlobs && !typeGlobs.some((candidate) => matchSearchGlob(candidate, relToSearch))) return false;
    return isWithinDirectory(file, repoRoot);
  });
  return { ok: true, files };
}

async function readHandler(
  cwd: string,
  args: Record<string, unknown>,
  policy?: RepositoryAccessPolicy,
  inspection?: TargetInspectionBroker,
): Promise<ToolResult> {
  const filePath = String(args.file_path ?? '');
  const bounded = await resolveRepoBoundedPath(cwd, filePath);
  if (!bounded.ok) return bounded.error;
  const { fullPath, repoRoot } = bounded;
  const relPath = toRepoRelativePosix(repoRoot, fullPath);
  const purpose = policy
    ? classifyPolicyPath(policy, relPath) === 'evidence'
      ? 'supporting-evidence'
      : 'primary-analysis'
    : undefined;
  if (policy) {
    const requestedDenied = policyDenyResult(policy, toRepoRelativePosix(repoRoot, resolveToolPath(repoRoot, filePath)));
    if (requestedDenied) return requestedDenied;
    const denied = policyDenyResult(policy, relPath);
    if (denied) return denied;
  }
  const startLine = Math.max(parseNumberArg(args.offset) ?? 1, 1);
  const requestedLimit = parseNumberArg(args.limit);
  const lineLimit = requestedLimit ? Math.min(requestedLimit, MAX_READ_LINES) : MAX_READ_LINES;
  const requestedBytes = parseNumberArg(args.max_bytes);
  const byteLimit = requestedBytes
    ? Math.min(Math.max(Math.floor(requestedBytes), 1), MAX_READ_BYTES)
    : MAX_READ_BYTES;

  try {
    const fileStats = await stat(fullPath);
    if (!fileStats.isFile()) {
      return errorResult(`Path is not a file: ${filePath}`);
    }
    const summary = inspection
      ? await inspection.inspect({
          operation: 'read',
          rootId: 'repo',
          relativePath: relPath,
          startLine,
          lineLimit,
          maxBytes: byteLimit,
          byteOffset: parseNumberArg(args.byte_offset),
          sourceHash: typeof args.source_hash === 'string' ? args.source_hash : undefined,
        })
      : null;
    if (summary && summary.status !== 'ok') {
      const result = errorResult(
        `Bounded read ${summary.status} for ${relPath}; bounded read limit requires a narrower line range or byte_offset/max_bytes range.\n${JSON.stringify({ complete: false, omitted: summary.omitted, diagnostics: summary.diagnostics })}`,
      );
      // A valid, hash-bound source exceeded only the requested excerpt size.
      // Source scan limits, denied paths and stale bytes are not query corrections.
      return summary.status === 'too_large' && summary.sourceHash
        && summary.diagnostics?.includes('requested-range-exceeds-page-limit; use a smaller line range or byteOffset')
        ? queryRecovery(result, recoveryKey('Read', repoRoot, relPath, summary.sourceHash)) : result;
    }
    const rendered = summary?.excerpt ?? '';
    const result = textResult(`Path: ${sanitizeInspectionPath(relPath)}\n${purpose ? `Purpose: ${purpose}\n` : ''}SHA256: ${summary?.sourceHash}\nBytes: ${summary?.bytes}\n` +
      `Inspection: ${JSON.stringify({ complete: summary?.complete, range: summary?.range, omitted: summary?.omitted })}\n\n` +
      (rendered || 'File is empty or range is beyond EOF'));
    return rendered && summary?.sourceHash
      ? queryRecovery(result, recoveryKey('Read', repoRoot, relPath, summary.sourceHash)) : result;
  } catch (err) {
    return errorResult(`Error reading file: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function grepHandler(
  cwd: string,
  args: Record<string, unknown>,
  policy?: RepositoryAccessPolicy,
  inspection?: TargetInspectionBroker,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');
  const bounded = await resolveRepoBoundedPath(cwd, typeof args.path === 'string' ? args.path : undefined);
  if (!bounded.ok) return bounded.error;
  const { fullPath: searchPath, repoRoot } = bounded;
  const globPattern = typeof args.glob === 'string' ? args.glob : undefined;
  const type = typeof args.type === 'string' ? args.type : undefined;
  const outputMode =
    args.output_mode === 'content' || args.output_mode === 'count'
      ? args.output_mode
      : 'files_with_matches';

  // A grep targeted directly at a single file is a read of that file — apply
  // the policy gate to it. Directory searches under a scoped policy are
  // constrained to the allowed file set BEFORE traversal (below); whole-repo
  // policies prune excluded paths via ignore globs and filter per-result.
  if (policy) {
    const searchStats = await stat(searchPath).catch(() => null);
    if (searchStats?.isFile()) {
      const requestedDenied = policyDenyResult(policy, toRepoRelativePosix(repoRoot,
        resolveToolPath(repoRoot, typeof args.path === 'string' ? args.path : undefined)));
      if (requestedDenied) return requestedDenied;
      const denied = policyDenyResult(policy, toRepoRelativePosix(repoRoot, searchPath));
      if (denied) return denied;
    }
  }
  const caseInsensitive = args['-i'] === true;
  const multiline = args.multiline === true;
  const context = parseNumberArg(args.context) ?? parseNumberArg(args['-C']);
  const contextBefore = parseNumberArg(args['-B']);
  const contextAfter = parseNumberArg(args['-A']);

  if (inspection) {
    const key = recoveryKey('Grep', repoRoot, toRepoRelativePosix(repoRoot, searchPath), pattern,
      globPattern ?? null, type ?? null, caseInsensitive, args.cursor ?? null, args.offset ?? 0);
    const success = (text: string) => queryRecovery(textResult(text), key);
    if (multiline) {
      const result = errorResult('Structured content search does not support multiline patterns; remove the multiline option for a line-oriented pattern or use an exact bounded read.');
      return pattern.includes('\n') ? result : queryRecovery(result, key);
    }
    if (context !== undefined || contextBefore !== undefined || contextAfter !== undefined) {
      return queryRecovery(errorResult('Structured content search returns match locations only and does not support context-line options; remove those options and use Read for source excerpts.'), key);
    }
    const searchStats = await stat(searchPath).catch(() => null);
    let files: string[];
    if (policy?.scoped) {
      const candidates = await scopedSearchCandidates(policy, repoRoot, searchPath, globPattern, type);
      if (!candidates.ok) return candidates.error;
      files = candidates.files.map((file) => relative(repoRoot, file).split(sep).join('/'));
    } else if (searchStats?.isFile()) {
      files = [relative(repoRoot, searchPath).split(sep).join('/')];
    } else if (searchStats?.isDirectory() && searchPath !== repoRoot) {
      const candidates = await unscopedDirectorySearchCandidates(
        repoRoot,
        searchPath,
        inspection,
        globPattern,
        type,
      );
      if (!candidates.ok) return candidates.error;
      files = candidates.files.map((file) => relative(repoRoot, file).split(sep).join('/'));
    } else {
      return errorResult('Structured content search requires an explicit file, explicit source directory, or declared scoped policy.');
    }
    if (files.length === 0) return success('No files found\nInspection: {"complete":true,"page_matches":0,"total_matches":0,"counts":"page-local"}');
    const summary = await inspection.inspect({
      operation: 'search',
      rootId: 'repo',
      files,
      pattern,
      caseInsensitive,
      projection: outputMode,
      maxMatches: Math.min(Math.max(Math.floor(parseNumberArg(args.head_limit) || DEFAULT_GREP_LIMIT), 1), 10_000),
      cursor: typeof args.cursor === 'string' ? args.cursor : undefined,
      offset: Math.max(Math.floor(parseNumberArg(args.offset) ?? 0), 0),
    });
    if (summary.status !== 'ok') {
      return errorResult(`Structured search ${summary.status}; use a narrower explicit file set or bounded read.\n${JSON.stringify({ complete: false, omitted: summary.omitted, diagnostics: summary.diagnostics })}`);
    }
    const visible = summary.facts ?? [];
    const metadata = `\nInspection: ${JSON.stringify({ complete: summary.complete, next_cursor: summary.nextCursor, cursor_binding: summary.cursorBinding,
      total_matches: summary.totalMatches, page_matches: visible.length, counts: 'page-local', source_hashes: summary.sourceHashes, omitted: summary.omitted, diagnostics: summary.diagnostics })}`;
    if (visible.length === 0) return success(`No matches found${metadata}`);
    if (outputMode === 'files_with_matches') {
      const matchedFiles = [...new Set(visible.map((fact) => fact.path).filter(Boolean))] as string[];
      return success(`Found ${matchedFiles.length} files in this match page\n${matchedFiles.map(sanitizeInspectionPath).join('\n')}${metadata}`);
    }
    if (outputMode === 'count') {
      const counts = new Map<string, number>();
      for (const fact of summary.facts ?? []) {
        if (fact.path) counts.set(fact.path, (counts.get(fact.path) ?? 0) + 1);
      }
      const rows = [...counts];
      const total = rows.reduce((sum, [, count]) => sum + count, 0);
      return success(`${rows.map(([path, count]) => `${sanitizeInspectionPath(path)}:${count}`).join('\n')}\n\nFound ${total} page occurrences across ${rows.length} files${metadata}`);
    }
    const rendered = visible.map((fact) => `${fact.path}:${fact.line}:${fact.column}`).join('\n');
    return success(`${rendered}${metadata}`);
  }
  return errorResult('Brokered structured search is unavailable.');
}

async function globHandler(
  cwd: string,
  args: Record<string, unknown>,
  policy?: RepositoryAccessPolicy,
  inspection?: TargetInspectionBroker,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');
  const bounded = await resolveRepoBoundedPath(cwd, typeof args.path === 'string' ? args.path : undefined);
  if (!bounded.ok) return bounded.error;
  const { fullPath: searchPath, repoRoot } = bounded;
  if (!policy?.scoped && searchPath === repoRoot) {
    return errorResult('Repository-root globbing is disabled; provide an explicit source directory.');
  }

  if (isAbsolute(pattern) && !isWithinDirectory(resolve(pattern), repoRoot)) {
    return errorResult(
      `Glob pattern escapes audited repository: ${pattern}. File tools are restricted to ${repoRoot}`,
    );
  }

  try {
    if (!inspection) return errorResult('Brokered path inventory is unavailable.');
    if (policy?.scoped && !scopedAllowedFiles(policy).some((file) =>
      isWithinDirectory(join(repoRoot, file), searchPath))) return textResult('No files found\nInspection: {"complete":true}');
    const inventory = await inspection.inspect({
      operation: 'enumerate', rootId: 'repo',
      relativeDir: relative(repoRoot, searchPath).split(sep).join('/') || '.',
      recursive: true,
      maxEntries: Math.min(Math.max(Math.floor(parseNumberArg(args.head_limit) || DEFAULT_GLOB_LIMIT), 1), MAX_STRUCTURED_SEARCH_FILES),
      pattern: isAbsolute(pattern) ? relative(searchPath, pattern).split(sep).join('/') : pattern,
      cursor: typeof args.cursor === 'string' ? args.cursor : undefined,
    });
    const metadata = `\nInspection: ${JSON.stringify({ complete: inventory.complete ?? false, next_cursor: inventory.nextCursor,
      cursor_binding: inventory.cursorBinding, entry_count: inventory.entryCount, omitted: inventory.omitted, diagnostics: inventory.diagnostics })}`;
    if (inventory.status !== 'ok') return errorResult(`Brokered path inventory ${inventory.status}${metadata}`);
    const filenames = (inventory.entries ?? []).filter((file) => !policy || isPolicyReadAllowed(policy, file));
    return textResult(`${filenames.length ? filenames.map(sanitizeInspectionPath).join('\n') : 'No files found'}${metadata}`);
  } catch (err) {
    return errorResult(`Error globbing files: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function buildFileTools(cwd: string, policy?: RepositoryAccessPolicy, suppliedSession?: InspectionSession): ToolDefinition[] {
  const session = suppliedSession ?? getInspectionSession(cwd, policy);
  validateInspectionSession(session, cwd, policy);
  const inspection = session.broker;
  const guarded = (handler: (args: Record<string, unknown>) => Promise<ToolResult>) => async (args: Record<string, unknown>): Promise<ToolResult> => {
    try { validateInspectionSession(session, cwd, policy); } catch {
      return errorResult('Inspection session does not match the current audit source policy');
    }
    const result = await handler(args);
    try { validateInspectionSession(session, cwd, policy); } catch {
      return errorResult('Inspection session does not match the current audit source policy');
    }
    return result;
  };
  const scopeNote = policy
    ? ' Access is restricted by the audit scope policy: excluded paths are always denied, and when a scope is declared, undeclared paths are denied too.'
    : '';
  return [
    {
      name: 'Read',
      effect: 'read-only',
      description:
        'Read bounded source from the authorized repository. Prefer offset/limit for numbered line ranges; byte_offset returns an exact UTF-8 fragment with absolute byte/line metadata for long lines. Large source files are streamed for full-source identity while only the bounded requested range is returned. Continue with the returned source hash; changed source is rejected.' +
        (policy
          ? ' Reads are tagged with the file\'s scope role (primary-analysis or supporting-evidence) and a SHA256 content hash.' + scopeNote
          : ''),
      inputSchema: {
        type: 'object',
        properties: {
          file_path: { type: 'string', description: 'Path to the file to read.' },
          offset: { type: 'number', description: '1-indexed line number to start reading from.' },
          limit: { type: 'number', description: `Maximum number of lines to read (max ${MAX_READ_LINES}).` },
          max_bytes: { type: 'number', description: `Maximum returned range bytes; broker may impose a smaller excerpt cap (max ${MAX_READ_BYTES}).` },
          byte_offset: { type: 'number', description: 'Optional zero-based source-byte offset for bounded fragments of very long lines. Overrides line selection; follow returned nextByteOffset.' },
          source_hash: { type: 'string', description: 'Expected full-source SHA256 when continuing an earlier read; changed source is rejected.' },
        },
        required: ['file_path'],
      },
      handler: guarded((args) => readHandler(cwd, args, policy, inspection)),
    },
    {
      name: 'Grep',
      effect: 'read-only',
      description:
        'Search files using line-oriented regular expressions. Content mode returns bounded path:line:column locations without matching source text; it supports explicit files, explicit source directories, or declared scope files, plus glob/type/cursor/case-insensitive filters. Every mode reports completeness; counts are page-local. Context-line and multiline options are rejected. Prefer this before bounded exact reads.' +
        scopeNote,
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Regex pattern to search for.' },
          path: { type: 'string', description: 'File or directory to search in.' },
          glob: { type: 'string', description: 'Glob filter for files.' },
          output_mode: {
            type: 'string',
            enum: ['content', 'files_with_matches', 'count'],
            description: 'Whether to return matching lines, matching file paths, or counts.',
          },
          '-B': { type: 'number', description: 'Number of lines of leading context.' },
          '-A': { type: 'number', description: 'Number of lines of trailing context.' },
          '-C': { type: 'number', description: 'Number of lines of surrounding context.' },
          context: { type: 'number', description: 'Alias for -C.' },
          '-n': { type: 'boolean', description: 'Show line numbers in content mode.' },
          '-i': { type: 'boolean', description: 'Case-insensitive search.' },
          type: { type: 'string', description: 'ripgrep file type filter.' },
          head_limit: { type: 'number', description: 'Maximum match locations per bounded page (all modes); 0 uses the safe default, never unlimited.' },
          offset: { type: 'number', description: 'Number of leading match locations to skip on the initial page; keep unchanged with a cursor.' },
          cursor: { type: 'string', description: 'Opaque next_cursor from this exact query; source/query changes invalidate it. Count mode reports page-local counts.' },
          multiline: { type: 'boolean', description: 'Enable multiline matching.' },
        },
        required: ['pattern'],
      },
      handler: guarded((args) => grepHandler(cwd, args, policy, inspection)),
    },
    {
      name: 'Glob',
      effect: 'read-only',
      description:
        'Find files by path pattern using the bounded inspection broker. Results use deterministic path order and source-namespace-bound continuation cursors. This tool returns matching paths and completeness metadata, so pair it with Read or Grep when you need source content.' +
        scopeNote,
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Glob pattern to match.' },
          path: { type: 'string', description: 'Directory to search in.' },
          head_limit: { type: 'number', description: 'Maximum paths per bounded page; default 100.' },
          cursor: { type: 'string', description: 'Opaque next_cursor from the same query and inspection session; changed namespace invalidates it.' },
        },
        required: ['pattern'],
      },
      handler: guarded((args) => globHandler(cwd, args, policy, inspection)),
    },
  ];
}

export function createFileTools(cwd: string, session?: InspectionSession): ToolDefinition[] {
  return buildFileTools(cwd, undefined, session);
}

/**
 * Scope-enforcing variants of the file tools (roadmap §1.3). Paths still
 * resolve repo-bounded (traversal/symlink-safe); on top of that the policy
 * denies excluded paths always and undeclared paths when a scope was
 * declared. Reads are tagged with the corpus role and a SHA256 content hash.
 *
 * Paths resolve against `policy.root` (not a caller-supplied cwd) so the
 * policy's anchor is authoritative even if the two ever diverge.
 */
export function createScopedFileTools(policy: RepositoryAccessPolicy, session?: InspectionSession): ToolDefinition[] {
  return buildFileTools(policy.root, policy, session);
}
