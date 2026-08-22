import { createHash } from 'crypto';
import { realpath, stat } from 'fs/promises';
import { basename, isAbsolute, join, relative, resolve, sep } from 'path';
import { minimatch } from 'minimatch';
import type { ToolDefinition, ToolResult } from '../providers/types.js';
import {
  classifyPolicyPath,
  isPolicyReadAllowed,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';
import { extractGlobBaseDirectory } from './glob.js';
import { ripgrepTypeGlobs } from './ripgrep.js';
import {
  sanitizeInspectionPath,
  type TargetInspectionBroker,
} from '../inspection/target-inspection.js';
import { createPlatformTargetInspectionBroker } from '../inspection/sandbox-runner.js';
import {
  acquisitionGroupRootFor,
  immunefiAcquisitionDir,
  vulnerableReposDir,
} from '../runtime/paths.js';

const DEFAULT_GREP_LIMIT = 250;
const DEFAULT_GLOB_LIMIT = 100;
const MAX_READ_LINES = 2_000;
const MAX_READ_BYTES = 256 * 1024;
const MAX_STRUCTURED_SEARCH_FILES = 1_000;

function textResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }] };
}

function errorResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }], isError: true };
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
    if (fileStats.size > byteLimit) {
      return errorResult(
        `File exceeds the hard bounded read limit (${byteLimit} bytes): ${relPath}. Use a structured search or an approved derived representation.`,
      );
    }

    const summary = inspection
      ? await inspection.inspect({
          operation: 'read',
          rootId: 'repo',
          relativePath: relPath,
          startLine,
          lineLimit,
          maxBytes: byteLimit,
        })
      : null;
    if (summary && summary.status !== 'ok') {
      return errorResult(
        `Bounded read ${summary.status} for ${relPath}; request a narrower explicit range or a structured search.`,
      );
    }
    const rendered = summary?.excerpt ?? '';
    if (rendered.length === 0) {
      return textResult(`File is empty or range is beyond EOF: ${relative(repoRoot, fullPath)}`);
    }

    if (policy && purpose) {
      // Scoped read provenance (ScopedReadResult, roadmap §1.3): the corpus
      // role and content hash travel with the content so evidence reads are
      // visibly tagged and every read is attributable.
      const sha256 = summary?.sourceHash ?? createHash('sha256').update(rendered).digest('hex');
      return textResult(
        `Path: ${relPath}\nPurpose: ${purpose}\nSHA256: ${sha256}\nBytes: ${summary?.bytes ?? byteLimit}\n\n${rendered}`,
      );
    }

    return textResult(rendered);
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
    if (multiline) {
      return errorResult('Structured content search does not support multiline patterns; use an exact bounded read.');
    }
    if (context !== undefined || contextBefore !== undefined || contextAfter !== undefined) {
      return errorResult('Structured content search returns match locations only and does not support context-line options.');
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
    if (files.length === 0) return textResult('No files found');
    const summary = await inspection.inspect({
      operation: 'search',
      rootId: 'repo',
      files,
      pattern,
      caseInsensitive,
    });
    if (summary.status !== 'ok') {
      return errorResult(`Structured search ${summary.status}; use a narrower explicit file set or bounded read.`);
    }
    const offset = Math.max(parseNumberArg(args.offset) ?? 0, 0);
    const requested = parseNumberArg(args.head_limit);
    const limit = requested === 0 ? undefined : (requested ?? DEFAULT_GREP_LIMIT);
    const visible = limit === undefined
      ? (summary.facts ?? []).slice(offset)
      : (summary.facts ?? []).slice(offset, offset + limit);
    if (visible.length === 0) return textResult('No matches found');
    if (outputMode === 'files_with_matches') {
      const matchedFiles = [...new Set((summary.facts ?? []).map((fact) => fact.path).filter(Boolean))] as string[];
      const paged = limit === undefined ? matchedFiles.slice(offset) : matchedFiles.slice(offset, offset + limit);
      if (paged.length === 0) return textResult('No files found');
      return textResult(`Found ${paged.length} files\n${paged.map(sanitizeInspectionPath).join('\n')}`);
    }
    if (outputMode === 'count') {
      const counts = new Map<string, number>();
      for (const fact of summary.facts ?? []) {
        if (fact.path) counts.set(fact.path, (counts.get(fact.path) ?? 0) + 1);
      }
      const rows = [...counts].slice(offset, limit === undefined ? undefined : offset + limit);
      if (rows.length === 0) return textResult('No matches found');
      const total = rows.reduce((sum, [, count]) => sum + count, 0);
      return textResult(`${rows.map(([path, count]) => `${sanitizeInspectionPath(path)}:${count}`).join('\n')}\n\nFound ${total} total occurrences across ${rows.length} files`);
    }
    const rendered = visible.map((fact) => `${fact.path}:${fact.line}:${fact.column}`).join('\n');
    const omitted = summary.omitted || (limit !== undefined && (summary.facts?.length ?? 0) > visible.length);
    return textResult(omitted ? `${rendered}\n\n[Structured matches truncated]` : rendered);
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
    let result: { files: string[]; truncated: boolean };
    if (policy?.scoped) {
      // Scoped policy: never enumerate the tree at all. Match the pattern
      // IN-PROCESS against the policy's allowed files under the search
      // path, so excluded/undeclared paths are not even enumerated.
      // (`--sort=modified` ordering is preserved via stat on the allowed
      // candidates only — allowed files may always be statted.)
      let searchPattern = pattern;
      let baseDir = searchPath;
      if (isAbsolute(pattern)) {
        const extracted = extractGlobBaseDirectory(pattern);
        if (extracted.baseDir) {
          baseDir = extracted.baseDir;
          searchPattern = extracted.relativePattern;
        }
      }
      const candidates = await scopedSearchCandidates(policy, repoRoot, baseDir, searchPattern);
      // glob patterns never carry a --type filter; an error here can only be
      // internal, so surface it as a tool error rather than silent empty.
      if (!candidates.ok) return candidates.error;
      const withMtime = await Promise.all(
        candidates.files.map(async (file) => ({
          file,
          mtimeMs: await stat(file).then((s) => s.mtimeMs).catch(() => 0),
        })),
      );
      withMtime.sort((a, b) => b.mtimeMs - a.mtimeMs || a.file.localeCompare(b.file));
      const all = withMtime.map((entry) => entry.file);
      result = {
        files: all.slice(0, DEFAULT_GLOB_LIMIT),
        truncated: all.length > DEFAULT_GLOB_LIMIT,
      };
    } else if (inspection) {
      const inventory = await inspection.inspect({
        operation: 'enumerate',
        rootId: 'repo',
        relativeDir: relative(repoRoot, searchPath).split(sep).join('/') || '.',
        recursive: true,
        maxEntries: MAX_STRUCTURED_SEARCH_FILES,
      });
      if (inventory.status !== 'ok' || inventory.omitted) {
        return errorResult(`Brokered path inventory ${inventory.status}; provide a narrower source directory.`);
      }
      const matches = (inventory.entries ?? [])
        .filter((entry) => matchSearchGlob(pattern, relative(searchPath, join(repoRoot, ...entry.split('/'))).split(sep).join('/')))
        .map((entry) => join(repoRoot, ...entry.split('/')));
      result = { files: matches.slice(0, DEFAULT_GLOB_LIMIT), truncated: matches.length > DEFAULT_GLOB_LIMIT };
    } else {
      return errorResult('Brokered path inventory is unavailable.');
    }
    // Scoped mode: excluded/undeclared paths must not surface at all.
    const visibleFiles = policy
      ? result.files.filter((file) =>
          isPolicyReadAllowed(policy, toRepoRelativePosix(repoRoot, file)))
      : result.files;
    const filenames = visibleFiles
      .filter((file) => !isInstructionFile(file))
      .map((file) => sanitizeInspectionPath(relative(repoRoot, file)));

    if (filenames.length === 0) {
      return textResult('No files found');
    }

    return textResult(
      [
        ...filenames,
        ...(result.truncated ? ['(Results are truncated. Consider using a more specific path or pattern.)'] : []),
      ].join('\n'),
    );
  } catch (err) {
    return errorResult(`Error globbing files: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function buildFileTools(cwd: string, policy?: RepositoryAccessPolicy): ToolDefinition[] {
  const inspectionRoot = resolve(policy?.root ?? cwd);
  const acquisitionGroup = immunefiAcquisitionDir();
  const vulnerableGroup = acquisitionGroupRootFor(inspectionRoot, vulnerableReposDir());
  const relativeToAcquisitionGroup = relative(acquisitionGroup, inspectionRoot).split(sep).join('/');
  const auditGroup = relativeToAcquisitionGroup && !relativeToAcquisitionGroup.startsWith('../')
    ? join(acquisitionGroup, relativeToAcquisitionGroup.split('/')[0])
    : undefined;
  const inspection = createPlatformTargetInspectionBroker({
    auditId: 'file-tools',
    roots: [{ id: 'repo', path: inspectionRoot, role: 'target', allowedDirectories: ['.'] }],
    forbiddenRoots: [
      vulnerableReposDir(),
      ...(vulnerableGroup ? [vulnerableGroup] : []),
      acquisitionGroup,
      ...(auditGroup ? [auditGroup] : []),
    ],
    excludedPrefixes: ['test/vulnerable-repos'],
  });
  const scopeNote = policy
    ? ' Access is restricted by the audit scope policy: excluded paths are always denied, and when a scope is declared, undeclared paths are denied too.'
    : '';
  return [
    {
      name: 'Read',
      effect: 'read-only',
      description:
        'Read a text file from the repository or local filesystem. Use this when you need exact code, line numbers, or surrounding context from a specific file. Prefer targeted reads with offset and limit when the file is large or when you already know the relevant region. This tool returns numbered lines only and does not summarize or interpret the file for you.' +
        (policy
          ? ' Reads are tagged with the file\'s scope role (primary-analysis or supporting-evidence) and a SHA256 content hash.' + scopeNote
          : ''),
      inputSchema: {
        type: 'object',
        properties: {
          file_path: { type: 'string', description: 'Path to the file to read.' },
          offset: { type: 'number', description: '1-indexed line number to start reading from.' },
          limit: { type: 'number', description: `Maximum number of lines to read (max ${MAX_READ_LINES}).` },
          max_bytes: { type: 'number', description: `Hard maximum file size to read (max ${MAX_READ_BYTES} bytes).` },
        },
        required: ['file_path'],
      },
      handler: async (args) => readHandler(cwd, args, policy, inspection),
    },
    {
      name: 'Grep',
      effect: 'read-only',
      description:
        'Search files using ripgrep-compatible regular expressions. Content mode returns bounded path:line:column locations without matching source text; it supports explicit files, explicit source directories, or declared scope files, plus glob/type/pagination/case-insensitive filters. Context-line and multiline options are rejected in structured content mode. Prefer this before bounded exact reads.' +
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
          head_limit: { type: 'number', description: 'Maximum number of results to return. Use 0 for unlimited.' },
          offset: { type: 'number', description: 'Number of leading results to skip.' },
          multiline: { type: 'boolean', description: 'Enable multiline matching.' },
        },
        required: ['pattern'],
      },
      handler: async (args) => grepHandler(cwd, args, policy, inspection),
    },
    {
      name: 'Glob',
      effect: 'read-only',
      description:
        'Find files by path pattern using fast glob-style matching backed by ripgrep file discovery. Use this when you know the filename shape or directory pattern you want, such as contracts, tests, interfaces, deploy scripts, or upgrade modules. This tool returns matching paths only, so pair it with Read or Grep when you need file contents.' +
        scopeNote,
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Glob pattern to match.' },
          path: { type: 'string', description: 'Directory to search in.' },
        },
        required: ['pattern'],
      },
      handler: async (args) => globHandler(cwd, args, policy, inspection),
    },
  ];
}

export function createFileTools(cwd: string): ToolDefinition[] {
  return buildFileTools(cwd);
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
export function createScopedFileTools(policy: RepositoryAccessPolicy): ToolDefinition[] {
  return buildFileTools(policy.root, policy);
}
