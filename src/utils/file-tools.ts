import { readFile, realpath, stat } from 'fs/promises';
import { isAbsolute, relative, resolve, sep } from 'path';
import type { ToolDefinition, ToolResult } from '../providers/types.js';
import { glob } from './glob.js';
import { ripGrep } from './ripgrep.js';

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

function formatLimitInfo(limit: number | undefined, offset: number): string {
  const parts: string[] = [];
  if (limit !== undefined) parts.push(`limit: ${limit}`);
  if (offset > 0) parts.push(`offset: ${offset}`);
  return parts.join(', ');
}

async function readHandler(
  cwd: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const filePath = String(args.file_path ?? '');
  const bounded = await resolveRepoBoundedPath(cwd, filePath);
  if (!bounded.ok) return bounded.error;
  const { fullPath, repoRoot } = bounded;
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

    return textResult(rendered);
  } catch (err) {
    return errorResult(`Error reading file: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function grepHandler(
  cwd: string,
  args: Record<string, unknown>,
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
  const headLimit = parseNumberArg(args.head_limit);
  const offset = Math.max(parseNumberArg(args.offset) ?? 0, 0);
  const showLineNumbers = args['-n'] !== false;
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

  if (type) {
    rgArgs.push('--type', type);
  }
  if (globPattern) {
    rgArgs.push('--glob', globPattern);
  }

  try {
    const results = await ripGrep(rgArgs, searchPath, AbortSignal.timeout(30_000));
    const limit = headLimit === 0 ? undefined : (headLimit ?? DEFAULT_GREP_LIMIT);
    const paginated = limit === undefined
      ? results.slice(offset)
      : results.slice(offset, offset + limit);
    const relativized = paginated.map((line) => relativizeLinePaths(line, repoRoot));
    const limitInfo = formatLimitInfo(
      limit !== undefined && results.length - offset > limit ? limit : undefined,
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
    const result = await glob(
      pattern,
      searchPath,
      DEFAULT_GLOB_LIMIT,
      AbortSignal.timeout(30_000),
    );
    const filenames = result.files.map((file) => relative(repoRoot, file));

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

export function createFileTools(cwd: string): ToolDefinition[] {
  return [
    {
      name: 'Read',
      description:
        'Read a text file from the repository or local filesystem. Use this when you need exact code, line numbers, or surrounding context from a specific file. Prefer targeted reads with offset and limit when the file is large or when you already know the relevant region. This tool returns numbered lines only and does not summarize or interpret the file for you.',
      inputSchema: {
        type: 'object',
        properties: {
          file_path: { type: 'string', description: 'Path to the file to read.' },
          offset: { type: 'number', description: '1-indexed line number to start reading from.' },
          limit: { type: 'number', description: `Maximum number of lines to read (max ${MAX_READ_LINES}).` },
        },
        required: ['file_path'],
      },
      handler: async (args) => readHandler(cwd, args),
    },
    {
      name: 'Grep',
      description:
        'Search file contents using ripgrep-compatible regular expressions across the codebase. Use this to find patterns, identifiers, function names, modifiers, storage accesses, and repeated security-relevant constructs before deciding which files to read. You can restrict the search with path, glob, type, pagination, case-insensitive matching, and multiline mode. Prefer this over broad file reads when you are exploring where a pattern appears.',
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
      handler: async (args) => grepHandler(cwd, args),
    },
    {
      name: 'Glob',
      description:
        'Find files by path pattern using fast glob-style matching backed by ripgrep file discovery. Use this when you know the filename shape or directory pattern you want, such as contracts, tests, interfaces, deploy scripts, or upgrade modules. This tool returns matching paths only, so pair it with Read or Grep when you need file contents.',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Glob pattern to match.' },
          path: { type: 'string', description: 'Directory to search in.' },
        },
        required: ['pattern'],
      },
      handler: async (args) => globHandler(cwd, args),
    },
  ];
}
