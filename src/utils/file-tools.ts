import { createHash } from 'crypto';
import { readFile, realpath, stat } from 'fs/promises';
import { basename, isAbsolute, join, relative, resolve, sep } from 'path';
import { minimatch } from 'minimatch';
import type { ToolDefinition, ToolResult } from '../providers/types.js';
import {
  classifyPolicyPath,
  isPolicyReadAllowed,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';
import { glob, extractGlobBaseDirectory } from './glob.js';
import { ripGrep, ripgrepTypeGlobs } from './ripgrep.js';

const DEFAULT_GREP_LIMIT = 250;
const DEFAULT_GLOB_LIMIT = 100;
const MAX_READ_LINES = 2_000;
const SEARCH_EXCLUSION_GLOBS = [
  '!**/.git/**',
  '!**/.svn/**',
  '!**/.hg/**',
  '!**/.bzr/**',
  '!**/.jj/**',
  '!**/.sl/**',
  '!**/node_modules/**',
  '!**/dist/**',
  '!**/build/**',
  '!**/target/**',
  '!**/coverage/**',
] as const;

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

function relativizeLinePaths(line: string, cwd: string): string {
  const firstColon = line.indexOf(':');
  if (firstColon <= 0) return line;

  const absolutePath = line.slice(0, firstColon);
  if (!isAbsolute(absolutePath)) return line;

  return `${relative(cwd, absolutePath)}${line.slice(firstColon)}`;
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

/**
 * Extract the absolute subject path from one ripgrep output line:
 *   files_with_matches: the whole line is a path
 *   content: `<path>:<line>:<text>` (matches) or `<path>-<line>-<text>` (context)
 *   count: `<path>:<count>`
 * Returns null for non-path lines (e.g. `--` group separators).
 */
function grepLinePath(
  line: string,
  outputMode: 'content' | 'files_with_matches' | 'count',
): string | null {
  if (outputMode === 'files_with_matches') {
    return isAbsolute(line) ? line : null;
  }
  const match = /^(.+?)(?::\d+(?::|$)|-\d+-)/.exec(line);
  return match && isAbsolute(match[1]) ? match[1] : null;
}

/** Drop grep result lines whose subject file the policy denies. */
function filterGrepLinesByPolicy(
  lines: string[],
  repoRoot: string,
  outputMode: 'content' | 'files_with_matches' | 'count',
  policy: RepositoryAccessPolicy,
): string[] {
  return lines.filter((line) => {
    const subject = grepLinePath(line, outputMode);
    // Lines with no parseable subject path (group separators, multiline
    // continuations) are dropped conservatively — in scoped mode nothing
    // unattributable may surface.
    if (!subject) return false;
    return isPolicyReadAllowed(policy, toRepoRelativePosix(repoRoot, subject));
  });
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
    .filter((path) => !policy.excluded.has(path))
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

/**
 * Ignore globs (`!path`) that prune the policy's excluded files from an
 * UNSCOPED traversal, anchored at the search root. Excluded files outside
 * the search path can't be reached and are skipped.
 */
function exclusionIgnoreGlobs(
  policy: RepositoryAccessPolicy,
  repoRoot: string,
  searchPath: string,
): string[] {
  const globs: string[] = [];
  for (const excluded of policy.excluded) {
    const abs = join(repoRoot, ...excluded.split('/'));
    if (abs !== searchPath && !isWithinDirectory(abs, searchPath)) continue;
    const rel = relative(searchPath, abs).split(sep).join('/');
    if (!rel || rel.startsWith('..')) continue;
    // Patterns without a separator match the basename at ANY depth in
    // gitignore semantics; a leading slash anchors them at the search root.
    globs.push(`!${rel.includes('/') ? rel : `/${rel}`}`);
  }
  return globs;
}

function formatLimitInfo(limit: number | undefined, offset: number): string {
  const parts: string[] = [];
  if (limit !== undefined) parts.push(`limit: ${limit}`);
  if (offset > 0) parts.push(`offset: ${offset}`);
  return parts.join(', ');
}

async function readHandler(
  cwd: string,
  args: Record<string, unknown>,
  policy?: RepositoryAccessPolicy,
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

  try {
    const fileStats = await stat(fullPath);
    if (!fileStats.isFile()) {
      return errorResult(`Path is not a file: ${filePath}`);
    }

    const content = await readFile(fullPath, 'utf-8');
    const lines = content.split('\n');
    const startIndex = startLine - 1;
    const endIndex = Math.min(startIndex + lineLimit, lines.length);
    const rendered = lines
      .slice(startIndex, endIndex)
      .map((line, index) => `${startIndex + index + 1}\t${line}`)
      .join('\n');

    if (rendered.length === 0) {
      return textResult(`File is empty or range is beyond EOF: ${relative(repoRoot, fullPath)}`);
    }

    if (policy && purpose) {
      // Scoped read provenance (ScopedReadResult, roadmap §1.3): the corpus
      // role and content hash travel with the content so evidence reads are
      // visibly tagged and every read is attributable.
      const sha256 = createHash('sha256').update(content).digest('hex');
      return textResult(
        `Path: ${relPath}\nPurpose: ${purpose}\nSHA256: ${sha256}\n\n${rendered}`,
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
  const headLimit = parseNumberArg(args.head_limit);
  const offset = Math.max(parseNumberArg(args.offset) ?? 0, 0);
  // Scoped content searches always carry line numbers: the policy filter
  // parses the `<path>:<line>:` prefix to attribute every line to a file,
  // and unnumbered `<path>:<text>` lines are not reliably parseable.
  const showLineNumbers = args['-n'] !== false || (policy !== undefined && outputMode === 'content');
  const caseInsensitive = args['-i'] === true;
  const multiline = args.multiline === true;
  const context = parseNumberArg(args.context) ?? parseNumberArg(args['-C']);
  const contextBefore = parseNumberArg(args['-B']);
  const contextAfter = parseNumberArg(args['-A']);

  const rgArgs = ['--hidden', '--max-columns', '500'];
  for (const exclusion of SEARCH_EXCLUSION_GLOBS) {
    rgArgs.push('--glob', exclusion);
  }

  if (multiline) {
    rgArgs.push('-U', '--multiline-dotall');
  }
  if (caseInsensitive) {
    rgArgs.push('-i');
  }

  if (outputMode === 'files_with_matches') {
    rgArgs.push('-l');
  } else if (outputMode === 'count') {
    rgArgs.push('-c');
  } else if (showLineNumbers) {
    rgArgs.push('-n');
  }

  if (outputMode === 'content') {
    if (context !== undefined) {
      rgArgs.push('-C', String(context));
    } else {
      if (contextBefore !== undefined) rgArgs.push('-B', String(contextBefore));
      if (contextAfter !== undefined) rgArgs.push('-A', String(contextAfter));
    }
  }

  if (pattern.startsWith('-')) {
    rgArgs.push('-e', pattern);
  } else {
    rgArgs.push(pattern);
  }

  // Scoped policy: constrain traversal to the allowed file set BEFORE rg
  // runs (explicit file targets — rg never walks the tree, so excluded or
  // undeclared files are never opened). The user's glob/type filters are
  // applied in-process to the candidate set because rg does not apply them
  // to explicit targets.
  let scopedTargets: string[] | null = null;
  if (policy?.scoped) {
    const candidates = await scopedSearchCandidates(policy, repoRoot, searchPath, globPattern, type);
    if (!candidates.ok) return candidates.error;
    scopedTargets = candidates.files;
  } else {
    if (type) {
      rgArgs.push('--type', type);
    }
    if (globPattern) {
      rgArgs.push('--glob', globPattern);
    }
    if (policy) {
      // Whole-repo policy: prune excluded paths up front so rg never opens
      // them (result-level filtering below is the second layer).
      for (const ignore of exclusionIgnoreGlobs(policy, repoRoot, searchPath)) {
        rgArgs.push('--glob', ignore);
      }
    }
  }

  try {
    let results: string[];
    if (scopedTargets) {
      // No allowed files under the search path → empty result WITHOUT
      // spawning rg (nothing may be opened outside the policy).
      results = [];
      const CHUNK_SIZE = 100;
      for (let i = 0; i < scopedTargets.length; i += CHUNK_SIZE) {
        const chunk = scopedTargets.slice(i, i + CHUNK_SIZE);
        results.push(...await ripGrep(rgArgs, chunk, AbortSignal.timeout(30_000)));
      }
    } else {
      results = await ripGrep(rgArgs, searchPath, AbortSignal.timeout(30_000));
    }
    // Scoped mode: matches in excluded/undeclared files must not surface.
    // Filter BEFORE pagination so limits apply to visible results.
    const visibleResults = policy
      ? filterGrepLinesByPolicy(results, repoRoot, outputMode, policy)
      : results;
    const limit = headLimit === 0 ? undefined : (headLimit ?? DEFAULT_GREP_LIMIT);
    const paginated = limit === undefined
      ? visibleResults.slice(offset)
      : visibleResults.slice(offset, offset + limit);
    const relativized = paginated.map((line) => relativizeLinePaths(line, repoRoot));
    const limitInfo = formatLimitInfo(
      limit !== undefined && visibleResults.length - offset > limit ? limit : undefined,
      offset,
    );

    if (outputMode === 'content') {
      const content = relativized.join('\n') || 'No matches found';
      return textResult(limitInfo ? `${content}\n\n[Showing results with pagination = ${limitInfo}]` : content);
    }

    if (outputMode === 'count') {
      let numMatches = 0;
      let numFiles = 0;
      for (const line of relativized) {
        const separator = line.lastIndexOf(':');
        if (separator <= 0) continue;
        const count = Number.parseInt(line.slice(separator + 1), 10);
        if (!Number.isNaN(count)) {
          numMatches += count;
          numFiles++;
        }
      }

      const summary = relativized.join('\n') || 'No matches found';
      const footer =
        numFiles > 0
          ? `\n\nFound ${numMatches} total occurrences across ${numFiles} files${limitInfo ? ` with pagination = ${limitInfo}` : ''}`
          : '';
      return textResult(summary + footer);
    }

    if (relativized.length === 0) {
      return textResult('No files found');
    }

    const header = `Found ${relativized.length} files${limitInfo ? ` ${limitInfo}` : ''}`;
    return textResult(`${header}\n${relativized.join('\n')}`);
  } catch (err) {
    return errorResult(`Error searching files: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function globHandler(
  cwd: string,
  args: Record<string, unknown>,
  policy?: RepositoryAccessPolicy,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');
  const bounded = await resolveRepoBoundedPath(cwd, typeof args.path === 'string' ? args.path : undefined);
  if (!bounded.ok) return bounded.error;
  const { fullPath: searchPath, repoRoot } = bounded;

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
    } else {
      result = await glob(
        pattern,
        searchPath,
        DEFAULT_GLOB_LIMIT,
        AbortSignal.timeout(30_000),
        // Whole-repo policy: prune excluded paths during traversal itself.
        policy ? exclusionIgnoreGlobs(policy, repoRoot, searchPath) : [],
      );
    }
    // Scoped mode: excluded/undeclared paths must not surface at all.
    const visibleFiles = policy
      ? result.files.filter((file) =>
          isPolicyReadAllowed(policy, toRepoRelativePosix(repoRoot, file)))
      : result.files;
    const filenames = visibleFiles.map((file) => relative(repoRoot, file));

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
        },
        required: ['file_path'],
      },
      handler: async (args) => readHandler(cwd, args, policy),
    },
    {
      name: 'Grep',
      effect: 'read-only',
      description:
        'Search file contents using ripgrep-compatible regular expressions across the codebase. Use this to find patterns, identifiers, function names, modifiers, storage accesses, and repeated security-relevant constructs before deciding which files to read. You can restrict the search with path, glob, type, pagination, case-insensitive matching, and multiline mode. Prefer this over broad file reads when you are exploring where a pattern appears.' +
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
      handler: async (args) => grepHandler(cwd, args, policy),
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
      handler: async (args) => globHandler(cwd, args, policy),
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
