/**
 * Argus-owned, fail-closed inspection broker for acquired repositories.
 *
 * This module is deliberately narrower than a general shell or filesystem
 * API.  Callers name a logical root and an operation; the broker validates the
 * resolved path, applies byte/entry limits, and returns a fixed-schema result.
 * Target-derived subprocess checks require an injected sandboxed runner.  A
 * missing runner is a typed failure, never an unsandboxed fallback.
 */

import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, mkdtemp, open, opendir, realpath, stat, writeFile } from 'node:fs/promises';
import type { Dirent } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { minimatch } from 'minimatch';
import { sanitizeProviderMessage } from '../providers/outcomes.js';
import { redactSecrets, type SecretValue } from '../utils/secrets.js';

const SUMMARY_VERSION = 1;
const DEFAULT_MAX_READ_BYTES = 256 * 1024;
const ABSOLUTE_MAX_READ_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_EXCERPT_BYTES = 64 * 1024;
const DEFAULT_MAX_ENTRIES = 10_000;
const MAX_PATTERN_BYTES = 4 * 1024;
const MAX_HANDLE_BYTES = 256;
const MAX_QUARANTINED_STREAM_BYTES = 4 * 1024 * 1024;
const MAX_SOURCE_SCAN_BYTES = 64 * 1024 * 1024;
const MAX_SEARCH_SCAN_BYTES = 256 * 1024 * 1024;
const MAX_NAMESPACE_ENTRIES = 100_000;
const MAX_CURSOR_STATES = 1_000;
export const MAX_INSPECTION_EVIDENCE_BYTES = 64 * 1024 * 1024;
const MAX_EVIDENCE_HANDLES = 10_000;
const MAX_EVIDENCE_HYDRATIONS = 10_000;
const MAX_EVIDENCE_SINKS = 256;
const MANDATORY_EXCLUDED_PREFIXES = [
  '.git', 'node_modules', 'target', 'out', 'cache', 'coverage',
  'dist', 'build', 'generated', 'artifacts',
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
  /** Optional exact source inventory; directories only authorize traversal to these files. */
  allowedFiles?: readonly string[];
  /** Exact normalized root-relative exclusions, not basename or directory-prefix rules. */
  excludedFiles?: readonly string[];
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
  /** Working-set/scan ceilings independent of returned page sizes. */
  maxSourceScanBytes?: number;
  maxSearchScanBytes?: number;
  maxNamespaceEntries?: number;
  maxCursorStates?: number;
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
  /** Observed input bytes before redaction/omission; offsets always address retained `bytes`. */
  totalBytes?: number;
  media: 'stdout' | 'stderr' | 'file';
  /** SHA256 and `bytes` bind the redacted UTF-8 representation retained locally. */
  representation: 'redacted-utf8';
  truncated?: boolean;
}

export interface EvidenceReadResult {
  status: 'ok' | 'too_large' | 'invalid';
  bytes: Buffer;
  totalBytes: number;
  truncated: boolean;
}

export interface InspectionEvidenceSink {
  /** False means overflow/closed: stop the producer. Raw bytes are never written to disk. */
  write(chunk: Uint8Array | string): boolean;
  /** Idempotent seal; persists only credential-redacted UTF-8. */
  close(): Promise<InspectionEvidenceHandle>;
}

export interface EvidenceHydrationRequest { offset: number; maxBytes: number; reason: string }
export interface EvidenceHydrationRecord {
  handleId: string;
  sha256: string;
  offset: number;
  maxBytes: number;
  reason: string;
  status: EvidenceReadResult['status'];
  returnedBytes: number;
}

export type InspectionSourceReadResult =
  | { status: 'ok'; relativePath: string; sourceHash: string; bytes: number; content: string }
  | { status: Exclude<InspectionStatus, 'ok'>; relativePath?: string };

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
  /** Completeness is relative to this exact query/source snapshot. */
  complete?: boolean;
  nextCursor?: string;
  cursorBinding?: string;
  totalMatches?: number;
  range?: { startByte: number; endByte: number; startLine: number; endLine: number; nextByteOffset?: number };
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
  | { operation: 'enumerate'; rootId: string; relativeDir: string; recursive?: boolean; maxEntries?: number; cursor?: string; pattern?: string }
  | { operation: 'read'; rootId: string; relativePath: string; startLine?: number; lineLimit?: number; maxBytes?: number; byteOffset?: number; sourceHash?: string }
  | { operation: 'search'; rootId: string; files: string[]; pattern: string; caseInsensitive?: boolean; maxMatches?: number; cursor?: string; offset?: number; projection?: 'content' | 'count' | 'files_with_matches' }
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
  requiresReason?: boolean;
}

type GitMetadataRead =
  | { status: 'ok'; bytes: Buffer; totalBytes: number; sha256: string }
  | { status: 'missing' | 'too_large' | 'failed' | 'stale' };

function hashBytes(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function parseGitObjectId(bytes: Uint8Array): string | null {
  const value = Buffer.from(bytes).toString('ascii').trim();
  return /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(value) ? value : null;
}

function parseGitHeadReference(bytes: Uint8Array): string | null {
  const value = Buffer.from(bytes).toString('utf8').trim();
  if (!value.startsWith('ref: ')) return null;
  const reference = value.slice(5);
  if (
    !reference.startsWith('refs/') ||
    reference.length > 1_024 ||
    reference.includes('..') ||
    reference.includes('@{') ||
    [...reference].some((character) =>
      character.codePointAt(0)! <= 0x20 || '~^:?*[\\'.includes(character)) ||
    reference.endsWith('.') ||
    reference.endsWith('/') ||
    reference.split('/').some((segment) => !segment || segment.startsWith('.'))
  ) return null;
  return reference;
}

function parsePackedReference(bytes: Uint8Array, reference: string): string | null {
  let match: string | null = null;
  for (const line of Buffer.from(bytes).toString('utf8').split('\n')) {
    if (!line || line.startsWith('#') || line.startsWith('^')) continue;
    const separator = line.indexOf(' ');
    if (separator < 0 || line.slice(separator + 1) !== reference) continue;
    const objectId = line.slice(0, separator);
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(objectId) || match !== null) return null;
    match = objectId;
  }
  return match;
}

async function boundedGitMetadataFile(
  gitRoot: string,
  relativePath: string,
  maxBytes: number,
): Promise<GitMetadataRead> {
  const normalized = normalizeRelative(relativePath);
  if (!normalized || normalized !== relativePath) return { status: 'failed' };
  const candidate = resolve(gitRoot, ...normalized.split('/'));
  try {
    const resolvedCandidate = await realpath(candidate);
    // Git metadata files are required to be ordinary in-tree paths. Refuse
    // symlink indirection even when it happens to resolve inside `.git`.
    if (resolvedCandidate !== candidate || !isContained(resolvedCandidate, gitRoot)) {
      return { status: 'failed' };
    }
    const loaded = await boundedFileBytes(resolvedCandidate, maxBytes);
    if (typeof loaded === 'string') {
      return { status: loaded === 'too_large' ? 'too_large' : loaded === 'stale' ? 'stale' : 'failed' };
    }
    return {
      status: 'ok',
      bytes: loaded.bytes,
      totalBytes: loaded.totalBytes,
      sha256: hashBytes(loaded.bytes),
    };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { status: 'missing' };
    return { status: 'failed' };
  }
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
  return { schemaVersion: SUMMARY_VERSION, status: 'rejected', operation, rootId, complete: false, relativePath: relativePath ? displayPath(relativePath) : undefined };
}

async function boundedFileBytes(
  path: string,
  maxBytes: number,
): Promise<{ bytes: Buffer; totalBytes: number } | Exclude<InspectionStatus, 'ok'>> {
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

/** Stream a complete source identity while retaining only bounded consumer state. */
async function streamSource(
  path: string,
  onChunk?: (bytes: Buffer, offset: number) => void,
  onLine?: (line: string, lineNumber: number, offset: number) => void,
  maxSourceBytes = MAX_SOURCE_SCAN_BYTES,
): Promise<{ sourceHash: string; bytes: number } | Exclude<InspectionStatus, 'ok'>> {
  const before = await stat(path);
  if (!before.isFile()) return 'failed';
  if (before.size > maxSourceBytes) return 'too_large';
  const handle = await open(path, 'r');
  const hash = createHash('sha256');
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let pending = '';
  let lineNumber = 1;
  let lineOffset = 0;
  let offset = 0;
  const consume = (text: string): boolean => {
    pending += text;
    let newline: number;
    while ((newline = pending.indexOf('\n')) >= 0) {
      const line = pending.slice(0, newline);
      if (Buffer.byteLength(line) > ABSOLUTE_MAX_READ_BYTES) return false;
      onLine?.(line, lineNumber++, lineOffset);
      lineOffset += Buffer.byteLength(line) + 1;
      pending = pending.slice(newline + 1);
    }
    return Buffer.byteLength(pending) <= ABSOLUTE_MAX_READ_BYTES;
  };
  try {
    const opened = await handle.stat();
    if (opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) return 'stale';
    const buffer = Buffer.alloc(64 * 1024);
    while (offset < before.size) {
      const read = await handle.read(buffer, 0, Math.min(buffer.length, before.size - offset), offset);
      if (read.bytesRead === 0) return 'stale';
      const chunk = buffer.subarray(0, read.bytesRead);
      hash.update(chunk);
      onChunk?.(chunk, offset);
      if (onLine && !consume(decoder.decode(chunk, { stream: true }))) return 'too_large';
      offset += read.bytesRead;
    }
    if (onLine) {
      if (!consume(decoder.decode())) return 'too_large';
      onLine(pending, lineNumber, lineOffset);
    }
    const after = await handle.stat();
    const current = await stat(path);
    if ([after, current].some((value) => value.dev !== before.dev || value.ino !== before.ino ||
      value.size !== before.size || value.mtimeMs !== before.mtimeMs || value.ctimeMs !== before.ctimeMs)) return 'stale';
    return { sourceHash: hash.digest('hex'), bytes: offset };
  } catch {
    return 'failed';
  } finally {
    await handle.close();
  }
}

async function boundedDirectoryEntries(path: string, limit: number): Promise<{ entries: Dirent[]; overflowed: boolean }> {
  const entries: Dirent[] = [];
  const directory = await opendir(path);
  for await (const entry of directory) {
    if (entries.length >= limit) return { entries, overflowed: true };
    entries.push(entry);
  }
  return { entries, overflowed: false };
}

export class TargetInspectionBroker {
  private readonly roots: readonly InspectionRoot[];
  private readonly excludedPrefixes: readonly string[];
  private readonly maxReadBytes: number;
  private readonly maxExcerptBytes: number;
  private readonly maxEntries: number;
  private readonly maxSourceScanBytes: number;
  private readonly maxSearchScanBytes: number;
  private readonly maxNamespaceEntries: number;
  private readonly maxCursorStates: number;
  private readonly forbiddenRoots: readonly string[];
  private quarantineDirPromise: Promise<string> | undefined;
  private readonly handles = new Map<string, StoredEvidence>();
  private readonly rootBindings = new Map<string, Promise<ResolvedRoot | null>>();
  private readonly cursors = new Map<string, { query: string; binding: string; offset: number }>();
  private readonly hydrationRecords: EvidenceHydrationRecord[] = [];
  private activeEvidenceSinks = 0;

  private queryKey(request: InspectionRequest): string {
    const { cursor: _cursor, ...query } = request as InspectionRequest & { cursor?: string };
    return hashBytes(Buffer.from(JSON.stringify(query)));
  }

  private cursorOffset(cursor: string | undefined, query: string, binding: string): number | null {
    if (cursor === undefined) return 0;
    if (cursor.length > MAX_HANDLE_BYTES) return null;
    const stored = this.cursors.get(cursor);
    return stored?.query === query && stored.binding === binding ? stored.offset : null;
  }

  private nextCursor(query: string, binding: string, offset: number): string | undefined {
    // Repeated identical pages do not consume unbounded state.
    for (const [id, value] of this.cursors) {
      if (value.query === query && value.binding === binding && value.offset === offset) return id;
    }
    if (this.cursors.size >= this.maxCursorStates) return undefined;
    const id = randomUUID();
    this.cursors.set(id, { query, binding, offset });
    return id;
  }

  private enumerationPage(
    request: Extract<InspectionRequest, { operation: 'enumerate' }>,
    entries: string[], binding: string, overflowed: boolean,
  ): InspectionSummary {
    if (request.pattern !== undefined) {
      if (Buffer.byteLength(request.pattern) > MAX_PATTERN_BYTES) return rejected(request.operation, request.rootId);
      entries = entries.filter((entry) => {
        const local = request.recursive && request.relativeDir !== '.' ? entry.slice(request.relativeDir.length + 1) : entry;
        return minimatch(request.pattern!.includes('/') ? local : basename(local), request.pattern!, { dot: true });
      });
    }
    const query = this.queryKey(request);
    const offset = this.cursorOffset(request.cursor, query, binding);
    if (offset === null) return { ...rejected(request.operation, request.rootId), status: 'stale', complete: false, omitted: { reason: 'source_changed' } };
    const limit = safeLimit(request.maxEntries, this.maxEntries, this.maxEntries);
    const visible: string[] = [];
    let pageBytes = 0;
    for (const entry of entries.slice(offset, offset + limit)) {
      const bytes = Buffer.byteLength(displayPath(entry)) + 1;
      if (pageBytes + bytes > this.maxExcerptBytes) break;
      visible.push(entry);
      pageBytes += bytes;
    }
    const more = offset + visible.length < entries.length;
    const nextCursor = more && visible.length > 0 ? this.nextCursor(query, binding, offset + visible.length) : undefined;
    return {
      schemaVersion: SUMMARY_VERSION, status: 'ok', operation: request.operation, rootId: request.rootId,
      relativePath: displayPath(request.relativeDir), entries: visible.map(displayPath), entryCount: entries.length,
      complete: !more && !overflowed, cursorBinding: binding,
      ...(nextCursor ? { nextCursor } : {}),
      ...(more || overflowed ? { omitted: { reason: 'entry_limit' as const, entries: Math.max(entries.length - offset - visible.length, 1) },
        ...(!nextCursor ? { diagnostics: [overflowed ? 'namespace-scan-limit' : visible.length === 0 ? 'entry-exceeds-page-limit' : 'cursor-capacity-limit'] } : {}),
      } : {}),
    };
  }

  constructor(
    private readonly policy: InspectionPolicy,
    private readonly commandRunner?: SandboxedCommandRunner,
  ) {
    this.roots = policy.roots.map((root) => Object.freeze({ ...root, path: resolve(root.path),
      ...(root.allowedDirectories ? { allowedDirectories: Object.freeze([...root.allowedDirectories]) } : {}),
      ...(root.allowedFiles ? { allowedFiles: Object.freeze([...root.allowedFiles]) } : {}),
      ...(root.excludedFiles ? { excludedFiles: Object.freeze([...root.excludedFiles]) } : {}),
    }));
    this.forbiddenRoots = (policy.forbiddenRoots ?? []).map((path) => resolve(path));
    this.excludedPrefixes = [...new Set([
      ...MANDATORY_EXCLUDED_PREFIXES,
      ...(policy.excludedPrefixes ?? []),
    ].map((prefix) => prefix.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '').toLowerCase()).filter(Boolean))];
    this.maxReadBytes = safeLimit(policy.maxReadBytes, DEFAULT_MAX_READ_BYTES, ABSOLUTE_MAX_READ_BYTES);
    this.maxExcerptBytes = safeLimit(policy.maxExcerptBytes, DEFAULT_MAX_EXCERPT_BYTES, DEFAULT_MAX_EXCERPT_BYTES);
    this.maxEntries = safeLimit(policy.maxEntries, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRIES);
    this.maxSourceScanBytes = safeLimit(policy.maxSourceScanBytes, MAX_SOURCE_SCAN_BYTES, MAX_SOURCE_SCAN_BYTES);
    this.maxSearchScanBytes = safeLimit(policy.maxSearchScanBytes, MAX_SEARCH_SCAN_BYTES, MAX_SEARCH_SCAN_BYTES);
    this.maxNamespaceEntries = safeLimit(policy.maxNamespaceEntries, MAX_NAMESPACE_ENTRIES, MAX_NAMESPACE_ENTRIES);
    this.maxCursorStates = safeLimit(policy.maxCursorStates, MAX_CURSOR_STATES, MAX_CURSOR_STATES);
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

  /** Raw UTF-8 source for deterministic pipeline consumers, still identity- and byte-bounded. */
  async readSource(rootId: string, requestedPath: string, maxBytes?: number): Promise<InspectionSourceReadResult> {
    const root = await this.root(rootId);
    const relativePath = root ? await this.relativePath(root, requestedPath) : null;
    if (!root || !relativePath) return { status: 'rejected' };
    const limit = safeLimit(maxBytes, this.maxReadBytes, this.maxReadBytes);
    try {
      const loaded = await boundedFileBytes(join(root.realPath, ...relativePath.split('/')), limit);
      if (typeof loaded === 'string') return { status: loaded, relativePath: displayPath(relativePath) };
      return {
        status: 'ok',
        relativePath: displayPath(relativePath),
        sourceHash: hashBytes(loaded.bytes),
        bytes: loaded.totalBytes,
        content: loaded.bytes.toString('utf8'),
      };
    } catch {
      return { status: 'failed', relativePath: displayPath(relativePath) };
    }
  }

  /** Trusted transport sink; grants no source path or subprocess authority. */
  createEvidenceSink(options: {
    label: string;
    media: InspectionEvidenceHandle['media'];
    maxBytes: number;
    secrets?: Iterable<string | SecretValue>;
  }): InspectionEvidenceSink {
    if (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 1 || options.maxBytes > MAX_INSPECTION_EVIDENCE_BYTES ||
      typeof options.label !== 'string' || options.label.length < 1 || options.label.length > 256 ||
      !['stdout', 'stderr', 'file'].includes(options.media)) throw new Error('Inspection evidence sink options are invalid');
    if (this.activeEvidenceSinks >= MAX_EVIDENCE_SINKS || this.handles.size + this.activeEvidenceSinks >= MAX_EVIDENCE_HANDLES) {
      throw new Error('Inspection evidence sink capacity exceeded');
    }
    const { maxBytes, media } = options;
    const secrets = [...(options.secrets ?? [])];
    const identity = hashBytes(Buffer.from(`${this.policy.auditId}\0${options.label}`)).slice(0, 24);
    const id = `evidence-${identity}-${randomUUID()}`;
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let retainedBytes = 0;
    let overflow = false;
    let sealing: Promise<InspectionEvidenceHandle> | undefined;
    const release = () => { for (const chunk of chunks) chunk.fill(0); chunks.length = 0; retainedBytes = 0; };
    this.activeEvidenceSinks++;
    return Object.freeze({
      write: (chunk: Uint8Array | string): boolean => {
        if (sealing) return false;
        const size = typeof chunk === 'string' ? Buffer.byteLength(chunk, 'utf8') : chunk.byteLength;
        if (size === 0) return !overflow;
        totalBytes = Math.min(Number.MAX_SAFE_INTEGER, totalBytes + size);
        if (overflow || retainedBytes + size > maxBytes) {
          overflow = true;
          // Do not persist a clipped credential prefix when the byte ceiling interrupts a token.
          release();
          return false;
        }
        chunks.push(Buffer.from(chunk));
        retainedBytes += size;
        return true;
      },
      close: (): Promise<InspectionEvidenceHandle> => {
        sealing ??= (async () => {
          try {
            const raw = Buffer.concat(chunks, retainedBytes);
            let text: string;
            try { text = overflow ? '[output omitted: byte limit]' : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw); }
            catch { text = '[output omitted: invalid UTF-8]'; overflow = true; }
            finally { raw.fill(0); release(); }
            text = redactSecrets(text, secrets);
            text = sanitizeProviderMessage(text, text.length);
            // Provider JSON/header spelling may quote the sensitive field name.
            text = text.replace(/("(?:api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|password|secret|cookie)"\s*:\s*)"(?:\\.|[^"\\])*"/giu, '$1"[redacted]"');
            text = text.replace(/\b(?:cookie|set-cookie|proxy-authorization)\s*:[^\r\n]*/giu, '[redacted]');
            let bytes = Buffer.from(text, 'utf8');
            if (bytes.length > maxBytes) { bytes = Buffer.alloc(0); overflow = true; }
            const handle = Object.freeze({ id, sha256: hashBytes(bytes), bytes: bytes.length, totalBytes,
              media, representation: 'redacted-utf8' as const, truncated: overflow });
            const path = join(await this.quarantineDir(), `${id}.bin`);
            await writeFile(path, bytes, { mode: 0o600, flag: 'wx' });
            this.handles.set(id, { path, handle, requiresReason: true });
            return handle;
          } catch { throw new Error('Inspection evidence sealing failed'); }
          finally { release(); secrets.length = 0; this.activeEvidenceSinks--; }
        })();
        return sealing;
      },
    });
  }

  evidenceHydrationLog(): readonly Readonly<EvidenceHydrationRecord>[] {
    return Object.freeze(this.hydrationRecords.map((record) => Object.freeze({ ...record })));
  }

  async hydrateEvidence(handle: InspectionEvidenceHandle, request: EvidenceHydrationRequest): Promise<EvidenceReadResult> {
    const invalid: EvidenceReadResult = { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: 0, truncated: false };
    if (this.hydrationRecords.length >= MAX_EVIDENCE_HYDRATIONS) return invalid;
    const index = this.hydrationRecords.length;
    this.hydrationRecords.push(Object.freeze({ handleId: 'unrecognized', sha256: '', offset: 0, maxBytes: 0,
      reason: 'pending', status: 'invalid', returnedBytes: 0 }));
    const valid = Number.isSafeInteger(request.offset) && request.offset >= 0 &&
      Number.isSafeInteger(request.maxBytes) && request.maxBytes > 0 && request.maxBytes <= DEFAULT_MAX_EXCERPT_BYTES &&
      typeof request.reason === 'string' && /^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,159}$/u.test(request.reason);
    const result = valid ? await this.readStoredEvidence(handle, request) : invalid;
    const stored = this.handles.get(handle.id);
    this.hydrationRecords[index] = Object.freeze({ handleId: stored?.handle.id ?? 'unrecognized', sha256: stored?.handle.sha256 ?? '',
      offset: valid ? request.offset : 0, maxBytes: valid ? request.maxBytes : 0,
      reason: valid ? sanitizeProviderMessage(request.reason, 160) : 'invalid-request',
      status: result.status, returnedBytes: result.bytes.length });
    return result;
  }

  async readEvidence(
    handle: InspectionEvidenceHandle,
    options: { offset?: number; maxBytes?: number; reason?: string } = {},
  ): Promise<EvidenceReadResult> {
    if (options.reason !== undefined || this.handles.get(handle.id)?.requiresReason) {
      return this.hydrateEvidence(handle, { offset: options.offset!, maxBytes: options.maxBytes!, reason: options.reason! });
    }
    return this.readStoredEvidence(handle, options);
  }

  private async readStoredEvidence(
    handle: InspectionEvidenceHandle,
    options: { offset?: number; maxBytes?: number },
  ): Promise<EvidenceReadResult> {
    const stored = this.handles.get(handle.id);
    if (
      !stored ||
      handle.id.length > MAX_HANDLE_BYTES ||
      handle.sha256 !== stored.handle.sha256 ||
      handle.bytes !== stored.handle.bytes ||
      (stored.requiresReason && (handle.totalBytes !== stored.handle.totalBytes || handle.truncated !== stored.handle.truncated)) ||
      handle.media !== stored.handle.media ||
      handle.representation !== stored.handle.representation
    ) {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: 0, truncated: false };
    }
    let bytes: Buffer;
    try {
      const info = await lstat(stored.path);
      if (!info.isFile() || info.nlink !== 1 || await realpath(stored.path) !== stored.path) throw new Error('Invalid evidence file');
      const loaded = await boundedFileBytes(stored.path, stored.handle.bytes);
      if (typeof loaded === 'string') throw new Error('Invalid evidence bytes');
      bytes = loaded.bytes;
    } catch {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: 0, truncated: false };
    }
    if (bytes.length !== stored.handle.bytes || hashBytes(bytes) !== stored.handle.sha256) {
      return { status: 'invalid', bytes: Buffer.alloc(0), totalBytes: bytes.length, truncated: false };
    }
    const offset = Math.max(Math.floor(options.offset ?? 0), 0);
    const maxBytes = safeLimit(options.maxBytes, 64 * 1024, 64 * 1024);
    const available = Math.max(bytes.length - offset, 0);
    // A view would retain the entire artifact for every hydrated page.
    const range = bytes.subarray(offset, offset + maxBytes);
    const bounded = Buffer.alloc(range.length);
    range.copy(bounded);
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
      const identity = await stat(realPath);
      if (!identity.isDirectory()) return null;
      for (const forbiddenRoot of this.forbiddenRoots) {
        const canonicalForbiddenRoot = await realpath(forbiddenRoot).catch(() => forbiddenRoot);
        if (realPath === canonicalForbiddenRoot) return null;
        const forbiddenIdentity = await stat(canonicalForbiddenRoot).catch(() => null);
        if (
          forbiddenIdentity?.isDirectory() &&
          forbiddenIdentity.dev === identity.dev &&
          forbiddenIdentity.ino === identity.ino
        ) return null;
      }
      return { definition, realPath, dev: identity.dev, ino: identity.ino };
    } catch {
      return null;
    }
  }

  private async relativePath(root: ResolvedRoot, value: string, allowDirectory = false): Promise<string | null> {
    const normalizedInput = value.trim().replaceAll('\\', '/').replace(/\/+$/u, '') || '.';
    const normalized = allowDirectory && normalizedInput === '.'
      ? '.'
      : normalizeRelative(value);
    if (!normalized || (!allowDirectory && normalized === '.')) return null;
    if (basename(normalized).toLowerCase() === 'agents.md') return null;
    if (isExcluded(normalized, this.excludedPrefixes)) return null;
    if (root.definition.excludedFiles?.includes(normalized)) return null;
    const allowedDirectories = root.definition.allowedDirectories;
    if (!isAllowedRelativePath(normalized, allowedDirectories)) return null;
    const candidate = normalized === '.'
      ? root.realPath
      : resolve(root.realPath, ...normalized.split('/'));
    let resolvedCandidate: string;
    try {
      resolvedCandidate = await realpath(candidate);
    } catch {
      return null;
    }
    if (!isContained(resolvedCandidate, root.realPath)) return null;
    const canonicalRelative = relative(root.realPath, resolvedCandidate).split(sep).join('/') || '.';
    if (
      canonicalRelative !== '.' && (
        basename(canonicalRelative).toLowerCase() === 'agents.md' ||
        isExcluded(canonicalRelative, this.excludedPrefixes)
      )
    ) return null;
    if (!isAllowedRelativePath(canonicalRelative, allowedDirectories)) return null;
    if (root.definition.excludedFiles?.includes(canonicalRelative)) return null;
    if (root.definition.allowedFiles && !(allowDirectory
      ? root.definition.allowedFiles.some((file) => canonicalRelative === '.' || file === canonicalRelative || file.startsWith(`${canonicalRelative}/`))
      : root.definition.allowedFiles.includes(canonicalRelative))) return null;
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
    const limit = this.maxNamespaceEntries;
    try {
      if (root.definition.allowedFiles) {
        const entries = new Set<string>();
        const identities: unknown[] = [];
        for (const path of root.definition.allowedFiles) {
          if (relativeDir !== '.' && !path.startsWith(`${relativeDir}/`)) continue;
          if (root.definition.excludedFiles?.includes(path)) continue;
          const safe = await this.relativePath(root, path);
          if (!safe) return { ...rejected(request.operation, request.rootId), status: 'stale', complete: false, omitted: { reason: 'source_changed' } };
          const metadata = await stat(join(root.realPath, safe));
          if (!metadata.isFile()) continue;
          identities.push([safe, metadata.dev, metadata.ino, metadata.size, metadata.mtimeMs, metadata.ctimeMs]);
          entries.add(request.recursive ? safe : (relativeDir === '.' ? safe : safe.slice(relativeDir.length + 1)).split('/')[0]);
          if (identities.length >= limit) break;
        }
        const binding = hashBytes(Buffer.from(JSON.stringify([root.dev, root.ino, identities])));
        return this.enumerationPage(request, [...entries].sort(), binding, identities.length >= limit);
      }
      const directoryPath = join(root.realPath, ...relativeDir.split('/'));
      const beforeStats = await stat(directoryPath);
      const beforeRealPath = await realpath(directoryPath);
      const entries: string[] = [];
      const identities: unknown[] = [];
      let traversalOverflowed = false;
      if (request.recursive) {
        const pending = [relativeDir];
        let visitedDirectories = 0;
        while (pending.length > 0 && entries.length <= limit) {
          visitedDirectories += 1;
          if (visitedDirectories > limit) {
            traversalOverflowed = true;
            break;
          }
          const currentRelative = pending.shift()!;
          const currentPath = currentRelative === '.'
            ? root.realPath
            : join(root.realPath, ...currentRelative.split('/'));
          const currentBefore = await stat(currentPath);
          const currentBeforeRealPath = await realpath(currentPath);
          const canonicalCurrentRelative = relative(root.realPath, currentBeforeRealPath).split(sep).join('/') || '.';
          if (
            !currentBefore.isDirectory() ||
            !isContained(currentBeforeRealPath, root.realPath) ||
            canonicalCurrentRelative !== currentRelative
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
          const discovered = await boundedDirectoryEntries(currentPath, limit);
          if (discovered.overflowed) traversalOverflowed = true;
          const children = discovered.entries.sort((a, b) => a.name.localeCompare(b.name));
          identities.push([currentRelative, currentBefore.dev, currentBefore.ino, currentBefore.mtimeMs, currentBefore.ctimeMs]);
          for (const entry of children) {
            if (entry.isSymbolicLink() || entry.name.toLowerCase() === 'agents.md') continue;
            const childRelative = currentRelative === '.'
              ? entry.name
              : `${currentRelative}/${entry.name}`;
            if (
              isExcluded(childRelative, this.excludedPrefixes) ||
              root.definition.excludedFiles?.includes(childRelative) ||
              !isAllowedRelativePath(childRelative, root.definition.allowedDirectories)
            ) continue;
            if (entry.isDirectory()) {
              if (pending.length + visitedDirectories >= limit) traversalOverflowed = true;
              else pending.push(childRelative);
            } else if (entry.isFile()) {
              const identity = await stat(join(currentPath, entry.name));
              identities.push([childRelative, identity.dev, identity.ino, identity.size, identity.mtimeMs, identity.ctimeMs]);
              entries.push(childRelative);
              if (entries.length > limit) break;
            }
          }
          const currentAfter = await stat(currentPath);
          const currentAfterRealPath = await realpath(currentPath);
          if (
            currentBefore.dev !== currentAfter.dev ||
            currentBefore.ino !== currentAfter.ino ||
            currentBefore.mtimeMs !== currentAfter.mtimeMs ||
            currentBeforeRealPath !== currentAfterRealPath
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
        }
        entries.sort();
      } else {
        const discovered = await boundedDirectoryEntries(directoryPath, limit);
        traversalOverflowed = discovered.overflowed;
        entries.push(...discovered.entries
          .filter((entry) => !entry.isSymbolicLink())
          .filter((entry) => entry.name.toLowerCase() !== 'agents.md')
          .filter((entry) => !isExcluded(`${relativeDir}/${entry.name}`, this.excludedPrefixes))
          .filter((entry) => !root.definition.excludedFiles?.includes(relativeDir === '.' ? entry.name : `${relativeDir}/${entry.name}`))
          .map((entry) => entry.name)
          .sort());
      }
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
      const binding = hashBytes(Buffer.from(JSON.stringify([root.dev, root.ino, beforeStats.mtimeMs, beforeStats.ctimeMs, identities, entries])));
      return this.enumerationPage(request, entries, binding, traversalOverflowed || entries.length > limit);
    } catch {
      return { ...rejected(request.operation, request.rootId, relativeDir), status: 'failed' };
    }
  }

  private async inspectRead(request: Extract<InspectionRequest, { operation: 'read' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    const relativePath = root ? await this.relativePath(root, request.relativePath) : null;
    if (!root || !relativePath) return rejected(request.operation, request.rootId, request.relativePath);
    const maxBytes = safeLimit(request.maxBytes, Math.min(this.maxReadBytes, this.maxExcerptBytes), Math.min(this.maxReadBytes, this.maxExcerptBytes));
    try {
      const startLine = Math.max(Math.floor(request.startLine ?? 1), 1);
      const lineLimit = Math.min(Math.max(Math.floor(request.lineLimit ?? 2_000), 1), 2_000);
      if (!Number.isSafeInteger(startLine) || !Number.isSafeInteger(lineLimit)) return rejected(request.operation, request.rootId);
      const byteOffset = request.byteOffset;
      if (byteOffset !== undefined && (!Number.isSafeInteger(byteOffset) || byteOffset < 0)) return rejected(request.operation, request.rootId);
      let rendered = '';
      let oversized = false;
      let firstByte = 0;
      let endByte = 0;
      let firstLine = startLine;
      let endLine = startLine;
      let totalLines = 0;
      const chunks: Buffer[] = [];
      let offsetLine = 1;
      const loaded = await streamSource(join(root.realPath, ...relativePath.split('/')),
        byteOffset === undefined ? undefined : (chunk, offset) => {
          const preceding = chunk.subarray(0, Math.max(0, Math.min(chunk.length, byteOffset - offset)));
          for (const byte of preceding) if (byte === 10) offsetLine++;
          const from = Math.max(byteOffset - offset, 0);
          const to = Math.min(byteOffset + maxBytes - offset, chunk.length);
          if (to > from) chunks.push(Buffer.from(chunk.subarray(from, to)));
        },
        byteOffset !== undefined ? undefined : (line, number, offset) => {
          totalLines = number;
          if (number < startLine || number >= startLine + lineLimit) return;
          const row = `${number}\t${line}`;
          if (Buffer.byteLength(rendered) + Buffer.byteLength(row) + (rendered ? 1 : 0) > maxBytes) { oversized = true; return; }
          if (oversized) return;
          if (!rendered) firstByte = offset;
          rendered += `${rendered ? '\n' : ''}${row}`;
          endByte = offset + Buffer.byteLength(line);
          endLine = number;
        }, this.maxSourceScanBytes);
      if (typeof loaded === 'string') {
        return {
          ...rejected(request.operation, request.rootId, relativePath),
          status: loaded,
          omitted: { reason: loaded === 'too_large' ? 'byte_limit' : loaded === 'stale' ? 'source_changed' : 'unsupported', bytes: maxBytes },
        };
      }
      const { sourceHash } = loaded;
      if (request.sourceHash !== undefined && request.sourceHash !== sourceHash) return {
        ...rejected(request.operation, request.rootId), status: 'stale', complete: false, omitted: { reason: 'source_changed' },
      };
      if (byteOffset !== undefined) {
        const bytes = Buffer.concat(chunks);
        let first = 0;
        let end = bytes.length;
        while (first < end && (bytes[first]! & 0xc0) === 0x80) first++;
        if (first > 0) return { ...rejected(request.operation, request.rootId, relativePath), sourceHash,
          diagnostics: ['byte-offset-is-not-a-utf8-boundary'], omitted: { reason: 'unsupported' } };
        if (byteOffset + end < loaded.bytes) {
          let boundary = end - 1;
          while (boundary >= first && (bytes[boundary]! & 0xc0) === 0x80) boundary--;
          if (boundary >= first) {
            const lead = bytes[boundary]!;
            const length = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
            if (boundary + length > end) end = boundary;
          }
        }
        firstByte = Math.min(byteOffset + first, loaded.bytes);
        endByte = Math.min(byteOffset + end, loaded.bytes);
        firstLine = offsetLine;
        const content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(first, end));
        endLine = firstLine + [...content].filter((char) => char === '\n').length;
        rendered = content;
        oversized = endByte <= byteOffset && byteOffset < loaded.bytes;
      }
      if (oversized) {
        return {
          schemaVersion: SUMMARY_VERSION,
          status: 'too_large',
          operation: request.operation,
          rootId: request.rootId,
          relativePath: displayPath(relativePath),
          sourceHash,
          bytes: loaded.bytes,
          complete: false,
          diagnostics: ['requested-range-exceeds-page-limit; use a smaller line range or byteOffset'],
          omitted: { reason: 'byte_limit', bytes: loaded.bytes },
        };
      }
      return {
        schemaVersion: SUMMARY_VERSION,
        status: 'ok',
        operation: request.operation,
        rootId: request.rootId,
        relativePath: displayPath(relativePath),
        sourceHash,
        bytes: loaded.bytes,
        excerpt: rendered,
        range: { startByte: firstByte, endByte, startLine: firstLine, endLine,
          ...(byteOffset !== undefined && endByte < loaded.bytes ? { nextByteOffset: endByte } : {}),
        },
        complete: byteOffset !== undefined ? endByte >= loaded.bytes : startLine + lineLimit > totalLines,
        ...((byteOffset !== undefined ? endByte < loaded.bytes : startLine + lineLimit <= totalLines)
          ? { omitted: { reason: 'byte_limit' as const, bytes: Math.max(loaded.bytes - endByte, 0) } } : {}),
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
    const query = this.queryKey(request);
    const stored = request.cursor ? this.cursors.get(request.cursor) : undefined;
    if (request.cursor && (!stored || stored.query !== query)) return {
      ...rejected(request.operation, request.rootId), status: 'stale', complete: false, omitted: { reason: 'source_changed' },
    };
    const offset = stored?.offset ?? (Number.isSafeInteger(request.offset) && request.offset! >= 0 ? request.offset! : 0);
    let totalMatches = 0;
    let scannedBytes = 0;
    let pageBytes = 0;
    let pageByteLimit = false;
    const seenFiles = new Set<string>();
    for (const file of request.files) {
      const relativePath = await this.relativePath(root, file);
      if (!relativePath) return rejected(request.operation, request.rootId, file);
      if (seenFiles.has(relativePath)) continue;
      seenFiles.add(relativePath);
      const filePath = join(root.realPath, ...relativePath.split('/'));
      scannedBytes += (await stat(filePath)).size;
      if (scannedBytes > this.maxSearchScanBytes) return {
        ...rejected(request.operation, request.rootId), status: 'too_large', complete: false,
        diagnostics: ['search-scan-byte-limit'], omitted: { reason: 'byte_limit', bytes: scannedBytes },
      };
      const loaded = await streamSource(filePath, undefined, (line, lineNumber) => {
        expression.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = expression.exec(line)) !== null) {
          const factBytes = Buffer.byteLength(displayPath(relativePath)) * 4 + 256;
          if (totalMatches >= offset && facts.length < maxMatches && !pageByteLimit) {
            if (pageBytes + factBytes > this.maxExcerptBytes) pageByteLimit = true;
            else {
              facts.push({ kind: 'match', path: displayPath(relativePath), line: lineNumber, column: match.index + 1, value: 'match' });
              pageBytes += factBytes;
            }
          }
          totalMatches++;
          if (match[0].length === 0) expression.lastIndex += 1;
        }
      }, this.maxSourceScanBytes);
      if (typeof loaded === 'string') {
        return {
          ...rejected(request.operation, request.rootId, relativePath),
          status: loaded,
          omitted: { reason: loaded === 'too_large' ? 'byte_limit' : loaded === 'stale' ? 'source_changed' : 'unsupported', bytes: this.maxReadBytes },
        };
      }
      sourceHashes[displayPath(relativePath)] = loaded.sourceHash;
    }
    const binding = hashBytes(Buffer.from(JSON.stringify([root.dev, root.ino, sourceHashes])));
    if (this.cursorOffset(request.cursor, query, binding) === null) return {
      ...rejected(request.operation, request.rootId), status: 'stale', complete: false, omitted: { reason: 'source_changed' },
    };
    const complete = offset + facts.length >= totalMatches;
    const nextCursor = !complete && facts.length > 0 ? this.nextCursor(query, binding, offset + facts.length) : undefined;
    return {
      schemaVersion: SUMMARY_VERSION,
      status: 'ok',
      operation: request.operation,
      rootId: request.rootId,
      facts,
      sourceHashes: Object.fromEntries([...new Set(facts.map((fact) => fact.path!))].map((path) => [path, sourceHashes[path]!])),
      complete, totalMatches, cursorBinding: binding,
      ...(nextCursor ? { nextCursor } : {}),
      ...(!complete ? { omitted: { reason: pageByteLimit ? 'byte_limit' as const : 'entry_limit' as const, entries: totalMatches - offset - facts.length },
        ...(!nextCursor ? { diagnostics: [facts.length === 0 ? 'match-exceeds-page-limit' : 'cursor-capacity-limit'] } : {}),
      } : {}),
    };
  }

  private async inspectCheck(request: Extract<InspectionRequest, { operation: 'check' }>): Promise<InspectionSummary> {
    const root = await this.root(request.rootId);
    if (!root) return rejected(request.operation, request.rootId);
    if (request.check === 'git-head') return this.inspectGitHead(request, root);
    if (!this.commandRunner) {
      return { ...rejected(request.operation, request.rootId), status: 'sandbox-unavailable', omitted: { reason: 'sandbox_required' } };
    }
    const commands: Record<Exclude<InspectionCheck, 'git-head'>, { command: string; args: string[] }> = {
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
    if (result.stdoutTruncated || result.stderrTruncated || evidence.some((handle) => handle.truncated)) {
      return {
        ...rejected(request.operation, request.rootId),
        status: 'failed',
        evidence,
        diagnostics: ['sandbox-output-incomplete'],
      };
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

  private async inspectGitHead(
    request: Extract<InspectionRequest, { operation: 'check' }>,
    root: ResolvedRoot,
  ): Promise<InspectionSummary> {
    try {
      const gitRoot = await realpath(join(root.realPath, '.git'));
      const gitStats = await stat(gitRoot);
      if (!gitStats.isDirectory() || !isContained(gitRoot, root.realPath)) {
        return { ...rejected(request.operation, request.rootId), status: 'unsupported', diagnostics: ['git-directory-required'] };
      }

      const headBefore = await boundedGitMetadataFile(gitRoot, 'HEAD', 1_024);
      if (headBefore.status !== 'ok') {
        return {
          ...rejected(request.operation, request.rootId),
          status: headBefore.status === 'too_large' ? 'too_large' : headBefore.status === 'stale' ? 'stale' : 'failed',
          diagnostics: ['git-head-unreadable'],
        };
      }

      const detachedObjectId = parseGitObjectId(headBefore.bytes);
      const reference = detachedObjectId ? null : parseGitHeadReference(headBefore.bytes);
      if (!detachedObjectId && !reference) {
        return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['git-head-malformed'] };
      }

      let objectId = detachedObjectId;
      let resolution: 'detached' | 'loose-ref' | 'packed-ref' = 'detached';
      let selectedPath = 'HEAD';
      let selectedRead: GitMetadataRead = headBefore;

      if (reference) {
        const loose = await boundedGitMetadataFile(gitRoot, reference, 256);
        if (loose.status === 'ok') {
          objectId = parseGitObjectId(loose.bytes);
          resolution = 'loose-ref';
          selectedPath = reference;
          selectedRead = loose;
        } else if (loose.status === 'missing') {
          const packed = await boundedGitMetadataFile(gitRoot, 'packed-refs', this.maxReadBytes);
          if (packed.status !== 'ok') {
            return {
              ...rejected(request.operation, request.rootId),
              status: packed.status === 'too_large' ? 'too_large' : packed.status === 'stale' ? 'stale' : 'failed',
              diagnostics: ['git-reference-unresolved'],
            };
          }
          objectId = parsePackedReference(packed.bytes, reference);
          resolution = 'packed-ref';
          selectedPath = 'packed-refs';
          selectedRead = packed;
        } else {
          return {
            ...rejected(request.operation, request.rootId),
            status: loose.status === 'too_large' ? 'too_large' : loose.status === 'stale' ? 'stale' : 'failed',
            diagnostics: ['git-reference-unreadable'],
          };
        }
      }

      if (!objectId || selectedRead.status !== 'ok') {
        return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['git-reference-malformed'] };
      }

      const [headAfter, selectedAfter, rootAfter] = await Promise.all([
        boundedGitMetadataFile(gitRoot, 'HEAD', 1_024),
        selectedPath === 'HEAD'
          ? Promise.resolve(headBefore)
          : boundedGitMetadataFile(gitRoot, selectedPath, selectedPath === 'packed-refs' ? this.maxReadBytes : 256),
        this.root(request.rootId),
      ]);
      const gitStatsAfter = await stat(gitRoot);
      if (
        !rootAfter ||
        headAfter.status !== 'ok' ||
        selectedAfter.status !== 'ok' ||
        headAfter.sha256 !== headBefore.sha256 ||
        selectedAfter.sha256 !== selectedRead.sha256 ||
        gitStatsAfter.dev !== gitStats.dev ||
        gitStatsAfter.ino !== gitStats.ino
      ) {
        return {
          ...rejected(request.operation, request.rootId),
          status: 'stale',
          diagnostics: ['git-metadata-changed'],
          omitted: { reason: 'source_changed' },
        };
      }

      const sourceHashes: Record<string, string> = {
        '.git/HEAD': headBefore.sha256,
        ...(selectedPath === 'HEAD' ? {} : { [`.git/${selectedPath}`]: selectedRead.sha256 }),
      };
      const aggregate = Object.entries(sourceHashes)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([path, sha256]) => `${path}\0${sha256}`)
        .join('\n');
      return {
        schemaVersion: SUMMARY_VERSION,
        status: 'ok',
        operation: request.operation,
        rootId: request.rootId,
        sourceHash: hashBytes(Buffer.from(aggregate, 'utf8')),
        sourceHashes,
        facts: [
          { kind: 'metadata', value: `commit=${objectId}` },
          { kind: 'metadata', value: `resolution=${resolution}` },
        ],
      };
    } catch {
      return { ...rejected(request.operation, request.rootId), status: 'failed', diagnostics: ['git-directory-unreadable'] };
    }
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
