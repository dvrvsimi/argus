import { createHash, randomUUID } from 'crypto';
import { existsSync } from 'fs';
import { mkdir, readFile, readdir, rename, unlink } from 'fs/promises';
import { dirname, join, resolve } from 'path';

import type { FindingV2 } from '../types/index.js';
import { reportsDir, runtimePath } from '../runtime/paths.js';
import type { Tracer } from '../trace/tracer.js';
import { writeFileAtomically } from '../utils/atomic-file.js';
import { effectiveFindingExcluded, effectiveFindingStatus } from '../verify/evidence-ledger.js';

export interface AuditOutputPaths {
  markdownPath: string;
  jsonPath: string;
  tracePath: string;
  metricsPath: string;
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
  if (path.endsWith('.trace.json')) return path.slice(0, -'.trace.json'.length);
  if (path.endsWith('.metrics.json')) return path.slice(0, -'.metrics.json'.length);
  return path.replace(/\.(md|markdown|json)$/i, '');
}

function isReportJson(name: string): boolean {
  return name.endsWith('.json') && !name.endsWith('.trace.json') && !name.endsWith('.metrics.json');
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
    };
  }

  const resolved = resolve(outputPath);
  const base = stripKnownSuffix(resolved);
  const lower = resolved.toLowerCase();
  const markdownPath = lower.endsWith('.md') || lower.endsWith('.markdown')
    ? resolved
    : `${base}.md`;
  const jsonPath = lower.endsWith('.json') && !lower.endsWith('.trace.json') && !lower.endsWith('.metrics.json')
    ? resolved
    : `${base}.json`;
  const tracePath = `${base}.trace.json`;
  const metricsPath = `${base}.metrics.json`;

  const uniquePaths = new Set([markdownPath, jsonPath, tracePath, metricsPath]);
  if (uniquePaths.size !== 4) {
    throw new Error(`Output path collision for ${outputPath}; choose a distinct report base path`);
  }

  return { markdownPath, jsonPath, tracePath, metricsPath };
}

export async function writeAuditOutputs(input: WriteAuditOutputInput): Promise<AuditOutputPaths> {
  const planned = planAuditOutputPaths(input.auditId, input.outputPath);
  const { markdownPath, jsonPath, tracePath, metricsPath } = planned;
  const outputDir = resolve(dirname(markdownPath));
  if (!existsSync(outputDir)) {
    await mkdir(outputDir, { recursive: true });
  }

  await writeFileAtomically(markdownPath, input.markdown);
  await writeFileAtomically(jsonPath, JSON.stringify(input.jsonReport, null, 2));
  const traceTempPath = `${tracePath}.${process.pid}.${randomUUID()}.tmp`;
  try {
    // Retain the in-memory trace until publication commits. If rename fails,
    // the orchestrator's crash path can still flush the original spans.
    await input.tracer.flush(traceTempPath, false);
    await rename(traceTempPath, tracePath);
    // Some embedders provide a minimal tracer-compatible test/adapter object;
    // the concrete Tracer exposes clear(), while the optional call preserves
    // compatibility with those existing structural implementations.
    input.tracer.clear?.();
  } catch (error) {
    await unlink(traceTempPath).catch(() => {});
    throw error;
  }
  await writeFileAtomically(metricsPath, JSON.stringify(input.metrics, null, 2));
  await registerAuditArtifacts({
    auditId: input.auditId,
    markdownPath,
    jsonPath,
    tracePath,
    metricsPath,
  });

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
      const parsed = JSON.parse(await readFile(jsonPath, 'utf-8')) as PersistedAuditReport;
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
      const parsed = JSON.parse(await readFile(jsonPath, 'utf-8')) as PersistedAuditReport;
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
