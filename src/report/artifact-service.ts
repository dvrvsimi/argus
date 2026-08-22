import { createHash, randomUUID } from 'crypto';
import { existsSync } from 'fs';
import { mkdir, readFile, readdir, rename, unlink } from 'fs/promises';
import { dirname, join, resolve } from 'path';

import type { FindingV2 } from '../types/index.js';
import { reportsDir, runtimePath } from '../runtime/paths.js';
import type { Tracer } from '../trace/tracer.js';
import { writeFileAtomically } from '../utils/atomic-file.js';
import { effectiveFindingExcluded, effectiveFindingStatus } from '../verify/evidence-ledger.js';
import { AUDIT_REPORT_SCHEMA_VERSION, parseAuditReportV3 } from './schema-v3.js';

export interface AuditOutputPaths {
  markdownPath: string;
  jsonPath: string;
  tracePath: string;
  metricsPath: string;
  rawProviderOutputPath: string;
}

export interface WriteAuditOutputInput {
  auditId: string;
  outputPath?: string;
  markdown: string;
  jsonReport: unknown;
  metrics: unknown;
  tracer: Tracer;
}

export interface RegisteredAuditArtifacts {
  auditId: string;
  markdownPath: string;
  jsonPath: string;
  tracePath: string;
  metricsPath: string;
  rawProviderOutputPath?: string;
  updatedAt: string;
}

interface PersistedAuditReport {
  audit_id?: string;
  target?: string;
  findings?: FindingV2[];
  findings_by_status?: {
    confirmed?: string[];
  };
}

function parsePersistedAuditReport(raw: string): PersistedAuditReport {
  const value = JSON.parse(raw) as unknown;
  if (value && typeof value === 'object' &&
      (value as { schemaVersion?: unknown }).schemaVersion === AUDIT_REPORT_SCHEMA_VERSION) {
    return parseAuditReportV3(value) as unknown as PersistedAuditReport;
  }
  return value as PersistedAuditReport;
}

export interface PersistedAuditRecord {
  auditId: string;
  repoPath: string;
  findings: FindingV2[];
  confirmedFindings: FindingV2[];
  reportPath?: string;
  reportMarkdown?: string;
}

function registryPath(): string {
  return runtimePath('data', 'reports', 'artifacts.json');
}

function registryEntriesDir(): string {
  return runtimePath('data', 'reports', 'artifacts.d');
}

function stripKnownSuffix(path: string): string {
  if (/\.raw-provider-output\.json$/iu.test(path)) return path.slice(0, -'.raw-provider-output.json'.length);
  if (/\.crash-trace\.json$/iu.test(path)) return path.slice(0, -'.crash-trace.json'.length);
  if (/\.trace\.json$/iu.test(path)) return path.slice(0, -'.trace.json'.length);
  if (/\.metrics\.json$/iu.test(path)) return path.slice(0, -'.metrics.json'.length);
  return path.replace(/\.(md|markdown|json)$/i, '');
}

function isReportJson(name: string): boolean {
  return name.endsWith('.json') && !name.endsWith('.trace.json') && !name.endsWith('.metrics.json') && !name.endsWith('.raw-provider-output.json');
}

function isRegisteredAuditArtifacts(entry: unknown): entry is RegisteredAuditArtifacts {
  return (
    Boolean(entry) &&
    typeof entry === 'object' &&
    typeof (entry as RegisteredAuditArtifacts).auditId === 'string' &&
    typeof (entry as RegisteredAuditArtifacts).markdownPath === 'string' &&
    typeof (entry as RegisteredAuditArtifacts).jsonPath === 'string' &&
    typeof (entry as RegisteredAuditArtifacts).tracePath === 'string' &&
    typeof (entry as RegisteredAuditArtifacts).metricsPath === 'string' &&
    typeof (entry as RegisteredAuditArtifacts).updatedAt === 'string'
  );
}

async function readLegacyRegistry(): Promise<RegisteredAuditArtifacts[]> {
  const path = registryPath();
  if (!existsSync(path)) return [];
  try {
    const raw = await readFile(path, 'utf-8');
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isRegisteredAuditArtifacts);
  } catch {
    return [];
  }
}

async function readRegistryEntries(): Promise<RegisteredAuditArtifacts[]> {
  const directory = registryEntriesDir();
  if (!existsSync(directory)) return [];
  const entries: RegisteredAuditArtifacts[] = [];
  for (const name of await readdir(directory)) {
    if (!name.endsWith('.json')) continue;
    try {
      const parsed = JSON.parse(await readFile(join(directory, name), 'utf-8')) as unknown;
      if (isRegisteredAuditArtifacts(parsed)) entries.push(parsed);
    } catch {
      // Ignore incomplete or manually corrupted registry entries.
    }
  }
  return entries;
}

function dedupeEntries(entries: RegisteredAuditArtifacts[]): RegisteredAuditArtifacts[] {
  const byJsonPath = new Map<string, RegisteredAuditArtifacts>();
  for (const entry of entries) {
    byJsonPath.set(resolve(entry.jsonPath), {
      ...entry,
      markdownPath: resolve(entry.markdownPath),
      jsonPath: resolve(entry.jsonPath),
      tracePath: resolve(entry.tracePath),
      metricsPath: resolve(entry.metricsPath),
      ...(entry.rawProviderOutputPath ? { rawProviderOutputPath: resolve(entry.rawProviderOutputPath) } : {}),
    });
  }
  return [...byJsonPath.values()].sort((a, b) => a.updatedAt.localeCompare(b.updatedAt));
}

export async function registerAuditArtifacts(entry: Omit<RegisteredAuditArtifacts, 'updatedAt'>): Promise<void> {
  const next: RegisteredAuditArtifacts = {
    ...entry,
    markdownPath: resolve(entry.markdownPath),
    jsonPath: resolve(entry.jsonPath),
    tracePath: resolve(entry.tracePath),
    metricsPath: resolve(entry.metricsPath),
    ...(entry.rawProviderOutputPath ? { rawProviderOutputPath: resolve(entry.rawProviderOutputPath) } : {}),
    updatedAt: new Date().toISOString(),
  };
  const directory = registryEntriesDir();
  await mkdir(directory, { recursive: true });
  const key = createHash('sha256').update(next.jsonPath).digest('hex');
  const path = join(directory, `${key}.json`);
  await writeFileAtomically(path, JSON.stringify(next, null, 2));
}

export async function listRegisteredAuditArtifacts(): Promise<RegisteredAuditArtifacts[]> {
  const [legacy, entries] = await Promise.all([readLegacyRegistry(), readRegistryEntries()]);
  return dedupeEntries([...legacy, ...entries]);
}

export function planAuditOutputPaths(auditId: string, outputPath?: string): AuditOutputPaths {
  if (!outputPath) {
    const markdownPath = join(reportsDir(), `${auditId}-report.md`);
    return {
      markdownPath,
      jsonPath: markdownPath.replace(/\.md$/i, '.json'),
      tracePath: markdownPath.replace(/\.md$/i, '.trace.json'),
      metricsPath: markdownPath.replace(/\.md$/i, '.metrics.json'),
      rawProviderOutputPath: markdownPath.replace(/\.md$/i, '.raw-provider-output.json'),
    };
  }

  const resolved = resolve(outputPath);
  const base = stripKnownSuffix(resolved);
  const lower = resolved.toLowerCase();
  const markdownPath = lower.endsWith('.md') || lower.endsWith('.markdown')
    ? resolved
    : `${base}.md`;
  const jsonPath = lower.endsWith('.json') && !lower.endsWith('.trace.json') && !lower.endsWith('.metrics.json') && !lower.endsWith('.raw-provider-output.json')
    ? resolved
    : `${base}.json`;
  const tracePath = `${base}.trace.json`;
  const metricsPath = `${base}.metrics.json`;
  const rawProviderOutputPath = `${base}.raw-provider-output.json`;

  const uniquePaths = new Set([markdownPath, jsonPath, tracePath, metricsPath, rawProviderOutputPath]);
  if (uniquePaths.size !== 5) {
    throw new Error(`Output path collision for ${outputPath}; choose a distinct report base path`);
  }

  return { markdownPath, jsonPath, tracePath, metricsPath, rawProviderOutputPath };
}

/** Derive a crash-only trace sibling without ever reusing the caller's path. */
export function planAuditCrashTracePath(auditId: string, outputPath?: string): string {
  if (!outputPath) return join(reportsDir(), `${auditId}-crash-trace.json`);
  return `${stripKnownSuffix(resolve(outputPath))}.crash-trace.json`;
}

export function planAuditCrashRawProviderOutputPath(auditId: string, outputPath?: string): string {
  if (!outputPath) return join(reportsDir(), `${auditId}-crash-raw-provider-output.json`);
  return `${stripKnownSuffix(resolve(outputPath))}.crash-raw-provider-output.json`;
}

interface StagedArtifact {
  destination: string;
  staged: string;
  backup: string;
}

async function cleanPaths(paths: Iterable<string>): Promise<void> {
  await Promise.all([...paths].map((path) => unlink(path).catch(() => {})));
}

export async function writeAuditOutputs(input: WriteAuditOutputInput): Promise<AuditOutputPaths> {
  const planned = planAuditOutputPaths(input.auditId, input.outputPath);
  const { markdownPath, jsonPath, tracePath, metricsPath, rawProviderOutputPath } = planned;
  const outputDir = resolve(dirname(markdownPath));
  if (!existsSync(outputDir)) {
    await mkdir(outputDir, { recursive: true });
  }

  const nonce = `${process.pid}.${randomUUID()}`;
  const stagedArtifacts: StagedArtifact[] = [
    markdownPath,
    jsonPath,
    tracePath,
    metricsPath,
    rawProviderOutputPath,
  ].map((destination) => ({
    destination,
    staged: `${destination}.${nonce}.stage`,
    backup: `${destination}.${nonce}.backup`,
  }));
  const [markdownArtifact, jsonArtifact, traceArtifact, metricsArtifact, rawProviderOutputArtifact] = stagedArtifacts;

  try {
    // Prepare every artifact completely before publishing any destination.
    await writeFileAtomically(markdownArtifact.staged, input.markdown);
    await writeFileAtomically(jsonArtifact.staged, JSON.stringify(input.jsonReport, null, 2));
    await input.tracer.flush(traceArtifact.staged, false);
    if (typeof input.tracer.flushRawArtifacts === 'function') {
      await input.tracer.flushRawArtifacts(rawProviderOutputArtifact.staged);
    } else {
      // Backward-compatible synthetic tracer fixtures still publish a
      // complete five-artifact set without gaining access to raw content.
      await writeFileAtomically(rawProviderOutputArtifact.staged, JSON.stringify({ version: '1.0', artifacts: [] }, null, 2));
    }
    await writeFileAtomically(metricsArtifact.staged, JSON.stringify(input.metrics, null, 2));
  } catch (error) {
    await cleanPaths(stagedArtifacts.map((artifact) => artifact.staged));
    throw error;
  }

  const backedUp: StagedArtifact[] = [];
  const published: StagedArtifact[] = [];
  try {
    // Preserve an existing output set so a failed commit can restore it.
    for (const artifact of stagedArtifacts) {
      if (!existsSync(artifact.destination)) continue;
      await rename(artifact.destination, artifact.backup);
      backedUp.push(artifact);
    }
    for (const artifact of stagedArtifacts) {
      await rename(artifact.staged, artifact.destination);
      published.push(artifact);
    }

    // Registry publication is the commit marker. Consumers never discover a
    // partially published set because this happens only after all five files.
    await registerAuditArtifacts({
      auditId: input.auditId,
      markdownPath,
      jsonPath,
      tracePath,
      metricsPath,
      rawProviderOutputPath,
    });
  } catch (error) {
    const rollbackErrors: unknown[] = [];
    for (const artifact of [...published].reverse()) {
      await unlink(artifact.destination).catch((rollbackError) => rollbackErrors.push(rollbackError));
    }
    for (const artifact of [...backedUp].reverse()) {
      await rename(artifact.backup, artifact.destination)
        .catch((rollbackError) => rollbackErrors.push(rollbackError));
    }
    await cleanPaths(stagedArtifacts.map((artifact) => artifact.staged));
    if (rollbackErrors.length > 0) {
      throw new AggregateError([error, ...rollbackErrors], 'Audit artifact publication and rollback both failed');
    }
    throw error;
  }

  // Backups are no longer needed once the registry commit succeeds. Cleanup
  // is best-effort because the authoritative destinations are now complete.
  await cleanPaths(backedUp.map((artifact) => artifact.backup));
  input.tracer.clear?.();

  return planned;
}

export async function listKnownReportJsonPaths(): Promise<string[]> {
  const paths = new Set<string>();

  for (const entry of await listRegisteredAuditArtifacts()) {
    if (existsSync(entry.jsonPath)) {
      paths.add(resolve(entry.jsonPath));
    }
  }

  const legacyDir = reportsDir();
  if (existsSync(legacyDir)) {
    for (const name of await readdir(legacyDir)) {
      if (!isReportJson(name)) continue;
      const path = resolve(join(legacyDir, name));
      if (existsSync(path)) {
        paths.add(path);
      }
    }
  }

  return [...paths].sort();
}

export async function listPersistedAuditIds(): Promise<string[]> {
  const ids: string[] = [];
  for (const jsonPath of await listKnownReportJsonPaths()) {
    try {
      const parsed = parsePersistedAuditReport(await readFile(jsonPath, 'utf-8'));
      if (typeof parsed.audit_id === 'string') ids.push(parsed.audit_id);
    } catch {
      // Ignore malformed historical reports.
    }
  }
  return [...new Set(ids)].sort();
}

export async function getPersistedAuditReport(auditId: string): Promise<PersistedAuditRecord | null> {
  const registeredArtifacts = await listRegisteredAuditArtifacts();
  const markdownPathByJsonPath = new Map(
    registeredArtifacts.map((entry) => [entry.jsonPath, entry.markdownPath] as const),
  );

  for (const jsonPath of await listKnownReportJsonPaths()) {
    try {
      const parsed = parsePersistedAuditReport(await readFile(jsonPath, 'utf-8'));
      if (parsed.audit_id !== auditId || !Array.isArray(parsed.findings)) continue;

      const confirmedIds = new Set(parsed.findings_by_status?.confirmed ?? []);
      const confirmedFindings = parsed.findings.filter((finding) =>
        confirmedIds.size > 0
          ? confirmedIds.has(finding.id)
          : effectiveFindingStatus(finding) === 'confirmed' && !effectiveFindingExcluded(finding),
      );
      const reportPath = markdownPathByJsonPath.get(jsonPath) ?? jsonPath.replace(/\.json$/i, '.md');
      const reportMarkdown = existsSync(reportPath) ? await readFile(reportPath, 'utf-8') : undefined;

      return {
        auditId,
        repoPath: parsed.target ?? '',
        findings: parsed.findings,
        confirmedFindings,
        reportPath,
        reportMarkdown,
      };
    } catch {
      // Ignore malformed historical reports and keep scanning.
    }
  }

  return null;
}
