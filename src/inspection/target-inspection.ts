/**
 * Argus-owned, fail-closed inspection broker for acquired repositories.
 *
 * This module is deliberately narrower than a general shell or filesystem
 * API.  Callers name a logical root and an operation; the broker validates the
 * resolved path, applies byte/entry limits, and returns a fixed-schema result.
 * Target-derived subprocess checks require an injected sandboxed runner.  A
 * missing runner is a typed failure, never an unsandboxed fallback.
 */

import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, open, readFile, readdir, realpath, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';

const SUMMARY_VERSION = 1;
const DEFAULT_MAX_READ_BYTES = 256 * 1024;
const DEFAULT_MAX_EXCERPT_BYTES = 64 * 1024;
const DEFAULT_MAX_ENTRIES = 1_000;
const MAX_PATTERN_BYTES = 4 * 1024;
const MAX_HANDLE_BYTES = 256;
const MAX_QUARANTINED_STREAM_BYTES = 64 * 1024;
const MANDATORY_EXCLUDED_PREFIXES = [
  '.git', 'node_modules', 'target', 'out', 'cache', 'coverage',
  'reports', 'manual-run', '.argus-runtime', 'data/memory',
] as const;

export type InspectionRootRole = 'target' | 'harness';
export type InspectionStatus = 'ok' | 'rejected' | 'too_large' | 'unsupported' | 'failed' | 'stale' | 'sandbox-unavailable';

export interface InspectionRoot {
  id: string;
  path: string;
  role: InspectionRootRole;
  /** Explicit relative directories permitted for reads/enumeration. `.` means the exact root. */
  allowedDirectories?: readonly string[];
}

export interface InspectionPolicy {
  auditId: string;
  roots: readonly InspectionRoot[];
  /** Known acquisition-group or parent roots that may never become inspection roots. */
  forbiddenRoots?: readonly string[];
  excludedPrefixes?: readonly string[];
  maxReadBytes?: number;
  maxExcerptBytes?: number;
  maxEntries?: number;
  quarantineDir?: string;
}

export interface InspectionFact {
  kind: 'match' | 'symbol' | 'diagnostic' | 'metadata';
  path?: string;
  line?: number;
  column?: number;
  value: string;
}

export interface InspectionEvidenceHandle {
  id: string;
  sha256: string;
  bytes: number;
  totalBytes?: number;
  media: 'stdout' | 'stderr' | 'file';
  /** Hash and byte counts bind the redacted UTF-8 representation retained locally. */
  representation: 'redacted-utf8';
  truncated?: boolean;
}

export interface EvidenceReadResult {
  status: 'ok' | 'too_large' | 'invalid';
  bytes: Buffer;
  totalBytes: number;
  truncated: boolean;
}

export interface InspectionSummary {
  schemaVersion: typeof SUMMARY_VERSION;
  status: InspectionStatus;
  operation: InspectionRequest['operation'];
  rootId?: string;
  relativePath?: string;
  sourceHash?: string;
  bytes?: number;
  facts?: InspectionFact[];
  sourceHashes?: Record<string, string>;
  entries?: string[];
  entryCount?: number;
  excerpt?: string;
  evidence?: InspectionEvidenceHandle[];
  diagnostics?: string[];
  omitted?: {
    reason: 'byte_limit' | 'entry_limit' | 'unsupported' | 'sandbox_required' | 'source_changed';
    bytes?: number;
    entries?: number;
    evidence?: InspectionEvidenceHandle[];
  };
}

export type InspectionRequest =
  | { operation: 'metadata'; rootId: string }
  | { operation: 'enumerate'; rootId: string; relativeDir: string; maxEntries?: number }
  | { operation: 'read'; rootId: string; relativePath: string; startLine?: number; lineLimit?: number; maxBytes?: number }
  | { operation: 'search'; rootId: string; files: string[]; pattern: string; caseInsensitive?: boolean; maxMatches?: number }
  | { operation: 'check'; rootId: string; check: InspectionCheck };

export type InspectionCheck = 'git-head' | 'git-status' | 'forge-version';

export interface SandboxedCommandRequest {
  root: InspectionRoot;
  command: string;
  args: readonly string[];
  cwd: string;
  readRoots: readonly string[];
  quarantineDir: string;
  readOnly: true;
  network: 'deny';
}

export interface SandboxedCommandResult {
  sandboxed: boolean;
  status: 'ok' | 'failed' | 'timeout' | 'spawn-error';
  code: number | null;
  stdout: string;
  stderr: string;
  stdoutBytes: number;
  stderrBytes: number;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
}

export type SandboxedCommandRunner = (request: SandboxedCommandRequest) => Promise<SandboxedCommandResult>;

interface ResolvedRoot {
  definition: InspectionRoot;
  realPath: string;
  dev: number;
  ino: number;
}

interface StoredEvidence {
  path: string;
  handle: InspectionEvidenceHandle;
}

function hashBytes(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function safeLimit(value: number | undefined, fallback: number, maximum: number): number {
  if (value === undefined || !Number.isFinite(value) || value <= 0) return fallback;
  return Math.min(Math.floor(value), maximum);
}

function isContained(child: string, parent: string): boolean {
  const c = resolve(child);
  const p = resolve(parent);
  return c === p || c.startsWith(p + sep);
}

function normalizeRelative(value: string): string | null {
  if (!value || value.includes('\0')) return null;
  if (value.startsWith('/') || /^[A-Za-z]:[\\/]/.test(value)) return null;
  const normalized = value.replaceAll('\\', '/');
  const segments = normalized.split('/').filter(Boolean);
  if (segments.length === 0 || segments.some((segment) => segment === '..')) return null;
  const result = segments.join('/');
  if (result === '.' || result.length > 4_096) return null;
  return result;
}

function isExcluded(relativePath: string, prefixes: readonly string[]): boolean {
  const segments = relativePath.replaceAll('\\', '/').split('/').filter(Boolean).map((segment) => segment.toLowerCase());
  return prefixes.some((prefix) => {
    const value = prefix.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '').split('/').filter(Boolean).map((segment) => segment.toLowerCase());
    if (value.length === 0 || value.length > segments.length) return false;
    return segments.some((_, index) => value.every((part, offset) => segments[index + offset] === part));
  });
}

function normalizeAllowedDirectory(value: string): string | null {
  if (!value || value.includes('\0') || value.startsWith('/') || /^[A-Za-z]:[\\/]/.test(value)) return null;
  const segments = value.replaceAll('\\', '/').split('/').filter((segment) => segment.length > 0 && segment !== '.');
  if (segments.some((segment) => segment === '..')) return null;
  return segments.join('/') || '.';
}

function isAllowedRelativePath(relativePath: string, directories: readonly string[] | undefined): boolean {
  if (!directories) return true;
  return directories.some((directory) => {
    const normalizedDirectory = normalizeAllowedDirectory(directory);
    if (!normalizedDirectory) return false;
    return normalizedDirectory === '.' ||
      relativePath === normalizedDirectory ||
      relativePath.startsWith(`${normalizedDirectory}/`);
  });
}

function sanitizedToken(value: string, maximum = MAX_HANDLE_BYTES): string {
  let output = '';
  for (const char of value) {
    const code = char.codePointAt(0)!;
    output += code < 0x20 || code === 0x7f
      ? `\\u${code.toString(16).padStart(4, '0')}`
      : char;
    if (output.length >= maximum) break;
  }
  return output.slice(0, maximum);
}

function displayPath(value: string): string {
  return sanitizedToken(value, 4_096);
}

export function sanitizeInspectionPath(value: string): string {
  return displayPath(value);
}

function rejected(operation: InspectionRequest['operation'], rootId?: string, relativePath?: string): InspectionSummary {
  return { schemaVersion: SUMMARY_VERSION, status: 'rejected', operation, rootId, relativePath: relativePath ? displayPath(relativePath) : undefined };
}

async function boundedFileBytes(path: string, maxBytes: number): Promise<{ bytes: Buffer; totalBytes: number } | InspectionStatus> {
  const fileStats = await stat(path);
  if (!fileStats.isFile()) return 'failed';
  if (fileStats.size > maxBytes) return 'too_large';

  const handle = await open(path, 'r');
  try {
    const bytes = Buffer.alloc(fileStats.size);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    const finalStats = await handle.stat();
    if (
      finalStats.size !== fileStats.size ||
      finalStats.mtimeMs !== fileStats.mtimeMs ||
      finalStats.dev !== fileStats.dev ||
      finalStats.ino !== fileStats.ino
    ) return 'stale';
    return { bytes: bytes.subarray(0, offset), totalBytes: finalStats.size };
  } finally {
    await handle.close();
  }
}

export class TargetInspectionBroker {
  private readonly roots: readonly InspectionRoot[];
  private readonly excludedPrefixes: readonly string[];
  private readonly maxReadBytes: number;
  private readonly maxExcerptBytes: number;
  private readonly maxEntries: number;
  private readonly forbiddenRoots: readonly string[];
  private quarantineDirPromise: Promise<string> | undefined;
  private readonly handles = new Map<string, StoredEvidence>();
  private readonly rootBindings = new Map<string, Promise<ResolvedRoot | null>>();

  constructor(
    private readonly policy: InspectionPolicy,
    private readonly commandRunner?: SandboxedCommandRunner,
  ) {
    this.roots = policy.roots.map((root) => ({ ...root, path: resolve(root.path) }));
    this.forbiddenRoots = (policy.forbiddenRoots ?? []).map((path) => resolve(path));
    this.excludedPrefixes = [...new Set([
      ...MANDATORY_EXCLUDED_PREFIXES,
      ...(policy.excludedPrefixes ?? []),
    ].map((prefix) => prefix.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '').toLowerCase()).filter(Boolean))];
    this.maxReadBytes = safeLimit(policy.maxReadBytes, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_READ_BYTES);
    this.maxExcerptBytes = safeLimit(policy.maxExcerptBytes, DEFAULT_MAX_EXCERPT_BYTES, DEFAULT_MAX_EXCERPT_BYTES);
    this.maxEntries = safeLimit(policy.maxEntries, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRIES);
    this.quarantineDirPromise = undefined;
  }

  async inspect(request: InspectionRequest): Promise<InspectionSummary> {
    switch (request.operation) {
      case 'metadata': return this.inspectMetadata(request);
      case 'enumerate': return this.inspectEnumeration(request);
      case 'read': return this.inspectRead(request);
      case 'search': return this.inspectSearch(request);
      case 'check': return this.inspectCheck(request);
    }
  }

  async readEvidence(
    handle: InspectionEvidenceHandle,
    options: { offset?: number; maxBytes?: number } = {},
  ): Promise<EvidenceReadResult> {
    const stored = this.handles.get(handle.id);
    if (
      !stored ||
      handle.id.length > MAX_HANDLE_BYTES ||
      handle.sha256 !== stored.handle.sha256 ||
      handle.bytes !== stored.handle.bytes ||
      handle.media !== stored.handle.media ||
      handle.representation !== stored.handle.representation
    ) {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: 0, truncated: false };
    }
    let bytes: Buffer;
    try {
      bytes = await readFile(stored.path);
    } catch {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: 0, truncated: false };
    }
    if (bytes.length !== stored.handle.bytes || hashBytes(bytes) !== stored.handle.sha256) {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: bytes.length, truncated: false };
    }
    const offset = Math.max(Math.floor(options.offset ?? 0), 0);
    const maxBytes = safeLimit(options.maxBytes, 64 * 1024, 64 * 1024);
    const available = Math.max(bytes.length - offset, 0);
    const bounded = bytes.subarray(offset, offset + maxBytes);
    const truncated = Boolean(stored.handle.truncated) || bounded.length < available;
    return {
      status: truncated ? 'too_large' : 'ok',
      bytes: bounded,
      totalBytes: stored.handle.totalBytes ?? bytes.length,
      truncated,
    };
  }

  private async initializeQuarantineDir(configured?: string): Promise<string> {
    const dir = configured ? resolve(configured) : await mkdtemp(join(tmpdir(), 'argus-inspection-'));
    const canonicalDir = await realpath(dir).catch(async () => {
      const parent = await realpath(dirname(dir)).catch(() => dirname(dir));
      return join(parent, basename(dir));
    });
    const forbidden = ['reports', 'manual-run', '.argus-runtime', 'data/memory'];
    if (forbidden.some((segment) => isExcluded(canonicalDir, [segment]))) {
      throw new Error('quarantine directory is a forbidden runtime or report path');
    }
    for (const root of this.roots) {
      try {
        const rootPath = await realpath(root.path);
        if (isContained(canonicalDir, rootPath) || isContained(rootPath, canonicalDir)) {
          throw new Error('quarantine directory must be separate from every inspection root');
        }
      } catch (error) {
        if (error instanceof Error && error.message.includes('quarantine directory')) throw error;
      }
    }
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const finalDir = await realpath(dir).catch(() => canonicalDir);
    if (forbidden.some((segment) => isExcluded(finalDir, [segment]))) {
      throw new Error('quarantine directory is a forbidden runtime or report path');
    }
    for (const root of this.roots) {
      const rootPath = await realpath(root.path).catch(() => root.path);
      if (isContained(finalDir, rootPath) || isContained(rootPath, finalDir)) {
        throw new Error('quarantine directory must be separate from every inspection root');
      }
    }
    return finalDir;
  }

  private async quarantineDir(): Promise<string> {
    this.quarantineDirPromise ??= this.initializeQuarantineDir(this.policy.quarantineDir);
    return this.quarantineDirPromise;
  }

  private async root(rootId: string): Promise<ResolvedRoot | null> {
    const definition = this.roots.find((candidate) => candidate.id === rootId);
    if (!definition) return null;
    let binding = this.rootBindings.get(rootId);
    if (!binding) {
      binding = this.bindRoot(definition);
      this.rootBindings.set(rootId, binding);
    }
    const pinned = await binding;
    if (!pinned) return null;
    try {
      const realPath = await realpath(definition.path);
      const current = await stat(realPath);
      if (realPath !== pinned.realPath || current.dev !== pinned.dev || current.ino !== pinned.ino) {
        return null;
      }
      return pinned;
    } catch {
      return null;
    }
  }

  private async bindRoot(definition: InspectionRoot): Promise<ResolvedRoot | null> {
    try {
      const realPath = await realpath(definition.path);
      for (const forbiddenRoot of this.forbiddenRoots) {
        const canonicalForbiddenRoot = await realpath(forbiddenRoot).catch(() => forbiddenRoot);
        if (realPath === canonicalForbiddenRoot) return null;
      }
      const identity = await stat(realPath);
      if (!identity.isDirectory()) return null;
      return { definition, realPath, dev: identity.dev, ino: identity.ino };
    } catch {
      return null;
    }
  }

  private async relativePath(root: ResolvedRoot, value: string, allowDirectory = false): Promise<string | null> {
    const normalized = normalizeRelative(value);
    if (!normalized || (!allowDirectory && normalized === '.')) return null;
    if (basename(normalized).toLowerCase() === 'agents.md') return null;
    if (isExcluded(normalized, this.excludedPrefixes)) return null;
    const allowedDirectories = root.definition.allowedDirectories;
    if (!isAllowedRelativePath(normalized, allowedDirectories)) return null;
    const candidate = resolve(root.realPath, ...normalized.split('/'));
    let resolvedCandidate: string;
    try {
      resolvedCandidate = await realpath(candidate);
    } catch {
      return null;
    }
    if (!isContained(resolvedCandidate, root.realPath)) return null;
    const canonicalRelative = relative(root.realPath, resolvedCandidate).split(sep).join('/');
    if (!canonicalRelative ||
      basename(canonicalRelative).toLowerCase() === 'agents.md' ||
      isExcluded(canonicalRelative, this.excludedPrefixes) ||
      !isAllowedRelativePath(canonicalRelative, allowedDirectories)) return null;
    return canonicalRelative;
  }

  private async inspectMetadata(request: Extract<InspectionRequest, { operation: 'metadata' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    if (!root) return rejected(request.operation, request.rootId);
    return {
      schemaVersion: SUMMARY_VERSION,
      status: 'ok',
      operation: request.operation,
      rootId: root.definition.id,
      facts: [{ kind: 'metadata', value: `role=${root.definition.role}` }],
    };
  }

  private async inspectEnumeration(request: Extract<InspectionRequest, { operation: 'enumerate' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    const relativeDir = root ? await this.relativePath(root, request.relativeDir, true) : null;
    if (!root || !relativeDir) return rejected(request.operation, request.rootId, request.relativeDir);
    const limit = safeLimit(request.maxEntries, this.maxEntries, this.maxEntries);
    try {
      const directoryPath = join(root.realPath, ...relativeDir.split('/'));
      const beforeStats = await stat(directoryPath);
      const beforeRealPath = await realpath(directoryPath);
      const entries = (await readdir(directoryPath, { withFileTypes: true }))
        .filter((entry) => entry.name.toLowerCase() !== 'agents.md')
        .filter((entry) => !isExcluded(`${relativeDir}/${entry.name}`, this.excludedPrefixes))
        .map((entry) => sanitizedToken(entry.name))
        .sort();
      const afterStats = await stat(directoryPath);
      const afterRealPath = await realpath(directoryPath);
      if (
        beforeStats.dev !== afterStats.dev ||
        beforeStats.ino !== afterStats.ino ||
        beforeStats.mtimeMs !== afterStats.mtimeMs ||
        beforeRealPath !== afterRealPath ||
        !isContained(afterRealPath, root.realPath)
      ) {
        return {
          schemaVersion: SUMMARY_VERSION,
          status: 'stale',
          operation: request.operation,
          rootId: request.rootId,
          relativePath: displayPath(relativeDir),
          omitted: { reason: 'source_changed' },
        };
      }
      const visible = entries.slice(0, limit);
      return {
        schemaVersion: SUMMARY_VERSION,
        status: 'ok',
        operation: request.operation,
        rootId: root.definition.id,
        relativePath: displayPath(relativeDir),
        entries: visible,
        entryCount: entries.length,
        ...(entries.length > visible.length
          ? { omitted: { reason: 'entry_limit' as const, entries: entries.length - visible.length } }
          : {}),
      };
    } catch {
      return { ...rejected(request.operation, request.rootId, relativeDir), status: 'failed' };
    }
  }

  private async inspectRead(request: Extract<InspectionRequest, { operation: 'read' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    const relativePath = root ? await this.relativePath(root, request.relativePath) : null;
    if (!root || !relativePath) return rejected(request.operation, request.rootId, request.relativePath);
    const maxBytes = safeLimit(request.maxBytes, this.maxReadBytes, this.maxReadBytes);
    try {
      const loaded = await boundedFileBytes(join(root.realPath, ...relativePath.split('/')), maxBytes);
      if (typeof loaded === 'string') {
        return {
          ...rejected(request.operation, request.rootId, relativePath),
          status: loaded,
          omitted: { reason: loaded === 'too_large' ? 'byte_limit' : loaded === 'stale' ? 'source_changed' : 'unsupported', bytes: maxBytes },
        };
      }
      const sourceHash = hashBytes(loaded.bytes);
      const text = loaded.bytes.toString('utf8');
      const lines = text.split('\n');
      const startLine = Math.max(Math.floor(request.startLine ?? 1), 1);
      const lineLimit = Math.min(Math.max(Math.floor(request.lineLimit ?? 2_000), 1), 2_000);
      const rendered = lines
        .slice(startLine - 1, startLine - 1 + lineLimit)
        .map((line, index) => `${startLine + index}\t${line}`)
        .join('\n');
      const excerptBytes = Buffer.byteLength(rendered, 'utf8');
      if (excerptBytes > this.maxExcerptBytes) {
        return {
          schemaVersion: SUMMARY_VERSION,
          status: 'too_large',
          operation: request.operation,
          rootId: request.rootId,
          relativePath: displayPath(relativePath),
          sourceHash,
          bytes: loaded.totalBytes,
          omitted: { reason: 'byte_limit', bytes: excerptBytes },
        };
      }
      return {
        schemaVersion: SUMMARY_VERSION,
        status: 'ok',
        operation: request.operation,
        rootId: request.rootId,
        relativePath: displayPath(relativePath),
        sourceHash,
        bytes: loaded.totalBytes,
        excerpt: rendered,
      };
    } catch {
      return { ...rejected(request.operation, request.rootId, relativePath), status: 'failed' };
    }
  }

  private async inspectSearch(request: Extract<InspectionRequest, { operation: 'search' }>): Promise<InspectionSummary> {
    if (Buffer.byteLength(request.pattern, 'utf8') > MAX_PATTERN_BYTES || request.files.length === 0 || request.files.length > this.maxEntries) {
      return rejected(request.operation, request.rootId);
    }
    if (request.pattern.includes('\n')) {
      return { ...rejected(request.operation, request.rootId), status: 'unsupported', omitted: { reason: 'unsupported' } };
    }
    let expression: RegExp;
    try {
      expression = new RegExp(request.pattern, request.caseInsensitive ? 'gi' : 'g');
    } catch {
      return rejected(request.operation, request.rootId);
    }
    const root = await this.root(request.rootId);
    if (!root) return rejected(request.operation, request.rootId);
    const facts: InspectionFact[] = [];
    const sourceHashes: Record<string, string> = {};
    const maxMatches = safeLimit(request.maxMatches, this.maxEntries, this.maxEntries);
    for (const file of request.files) {
      const relativePath = await this.relativePath(root, file);
      if (!relativePath) return rejected(request.operation, request.rootId, file);
      const loaded = await boundedFileBytes(join(root.realPath, ...relativePath.split('/')), this.maxReadBytes);
      if (typeof loaded === 'string') {
        return {
          ...rejected(request.operation, request.rootId, relativePath),
          status: loaded,
          omitted: { reason: loaded === 'too_large' ? 'byte_limit' : loaded === 'stale' ? 'source_changed' : 'unsupported', bytes: this.maxReadBytes },
        };
      }
      sourceHashes[displayPath(relativePath)] = hashBytes(loaded.bytes);
      const lines = loaded.bytes.toString('utf8').split('\n');
      lines.forEach((line, index) => {
        expression.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = expression.exec(line)) !== null && facts.length < maxMatches) {
          facts.push({ kind: 'match', path: displayPath(relativePath), line: index + 1, column: match.index + 1, value: 'match' });
          if (match[0].length === 0) expression.lastIndex += 1;
        }
      });
      if (facts.length >= maxMatches) break;
    }
    return {
      schemaVersion: SUMMARY_VERSION,
      status: 'ok',
      operation: request.operation,
      rootId: request.rootId,
      facts,
      sourceHashes,
      ...(facts.length >= maxMatches ? { omitted: { reason: 'entry_limit', entries: 1 } } : {}),
    };
  }

  private async inspectCheck(request: Extract<InspectionRequest, { operation: 'check' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    if (!root) return rejected(request.operation, request.rootId);
    if (!this.commandRunner) {
      return { ...rejected(request.operation, request.rootId), status: 'sandbox-unavailable', omitted: { reason: 'sandbox_required' } };
    }
    const commands: Record<InspectionCheck, { command: string; args: string[] }> = {
      'git-head': { command: 'git', args: ['rev-parse', 'HEAD'] },
      'git-status': { command: 'git', args: ['status', '--porcelain=v1'] },
      'forge-version': { command: 'forge', args: ['--version'] },
    };
    const command = commands[request.check];
    let quarantineDir: string;
    try {
      quarantineDir = await this.quarantineDir();
    } catch {
      return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['quarantine-path-rejected'] };
    }
    let result: SandboxedCommandResult;
    try {
      result = await this.commandRunner({
        root: { ...root.definition, path: root.realPath },
        command: command.command,
        args: command.args,
        cwd: root.realPath,
        readRoots: request.check === 'forge-version' ? [] : [root.realPath],
        quarantineDir,
        readOnly: true,
        network: 'deny',
      });
    } catch {
      return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['sandbox-runner-failed'] };
    }
    let evidence: InspectionEvidenceHandle[];
    try {
      evidence = await this.quarantineResult(result, request.check, quarantineDir);
    } catch {
      return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['quarantine-write-failed'] };
    }
    if (!result.sandboxed) {
      return { ...rejected(request.operation, request.rootId), status: 'sandbox-unavailable', evidence, omitted: { reason: 'sandbox_required', evidence } };
    }
    const facts: InspectionFact[] = [{ kind: 'diagnostic', value: `status=${result.status}` }];
    if (request.check === 'git-status') facts.push({ kind: 'metadata', value: `clean=${result.stdoutBytes === 0}` });
    return {
      schemaVersion: SUMMARY_VERSION,
      status: result.status === 'ok' ? 'ok' : 'failed',
      operation: request.operation,
      rootId: request.rootId,
      facts,
      evidence,
      diagnostics: result.stderrBytes > 0 ? ['stderr-captured'] : [],
    };
  }

  private async quarantineResult(
    result: SandboxedCommandResult,
    label: string,
    quarantineDir: string,
  ): Promise<InspectionEvidenceHandle[]> {
    const evidence: InspectionEvidenceHandle[] = [];
    for (const [media, value, reportedBytes, truncated] of [
      ['stdout', result.stdout, result.stdoutBytes, result.stdoutTruncated ?? false] as const,
      ['stderr', result.stderr, result.stderrBytes, result.stderrTruncated ?? false] as const,
    ]) {
      const encodedBytes = Buffer.byteLength(value, 'utf8');
      const totalBytes = Math.max(Number.isFinite(reportedBytes) ? Math.floor(reportedBytes) : 0, encodedBytes, 0);
      if (totalBytes === 0) continue;
      const candidate = encodedBytes > MAX_QUARANTINED_STREAM_BYTES
        ? value.slice(-MAX_QUARANTINED_STREAM_BYTES)
        : value;
      let buffer = Buffer.from(candidate, 'utf8');
      if (buffer.length > MAX_QUARANTINED_STREAM_BYTES) {
        buffer = buffer.subarray(buffer.length - MAX_QUARANTINED_STREAM_BYTES);
        while (buffer.length > 0 && (buffer[0] & 0xc0) === 0x80) buffer = buffer.subarray(1);
      }
      const wasTruncated = truncated || encodedBytes > buffer.length || totalBytes > buffer.length;
      const sha256 = hashBytes(buffer);
      const id = `${this.policy.auditId}-${label}-${media}-${sha256.slice(0, 16)}`
        .replace(/[^A-Za-z0-9._-]/g, '_')
        .slice(0, MAX_HANDLE_BYTES);
      const path = join(quarantineDir, `${id}.bin`);
      await writeFile(path, buffer, { mode: 0o600 });
      const handle: InspectionEvidenceHandle = {
        id,
        sha256,
        bytes: buffer.length,
        totalBytes,
        media,
        representation: 'redacted-utf8',
        truncated: wasTruncated,
      };
      this.handles.set(id, { path, handle });
      evidence.push(handle);
    }
    return evidence;
  }
}
