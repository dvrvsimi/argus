import { existsSync } from 'fs';
import { mkdir, readFile, readdir, writeFile } from 'fs/promises';
import { dirname, join, resolve } from 'path';

import type { FindingV2 } from '../types/index.js';
import { reportsDir, runtimePath } from '../runtime/paths.js';
import type { Tracer } from '../trace/tracer.js';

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

function stripKnownSuffix(path: string): string {
  if (path.endsWith('.trace.json')) return path.slice(0, -'.trace.json'.length);
  if (path.endsWith('.metrics.json')) return path.slice(0, -'.metrics.json'.length);
  return path.replace(/\.(md|markdown|json)$/i, '');
}

function isReportJson(name: string): boolean {
  return name.endsWith('.json') && !name.endsWith('.trace.json') && !name.endsWith('.metrics.json');
}

async function readRegistry(): Promise<RegisteredAuditArtifacts[]> {
  const path = registryPath();
  if (!existsSync(path)) return [];
  try {
    const raw = await readFile(path, 'utf-8');
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((entry): entry is RegisteredAuditArtifacts => (
      Boolean(entry) &&
      typeof entry === 'object' &&
      typeof (entry as RegisteredAuditArtifacts).auditId === 'string' &&
      typeof (entry as RegisteredAuditArtifacts).markdownPath === 'string' &&
      typeof (entry as RegisteredAuditArtifacts).jsonPath === 'string' &&
      typeof (entry as RegisteredAuditArtifacts).tracePath === 'string' &&
      typeof (entry as RegisteredAuditArtifacts).metricsPath === 'string' &&
      typeof (entry as RegisteredAuditArtifacts).updatedAt === 'string'
    ));
  } catch {
    return [];
  }
}

async function writeRegistry(entries: RegisteredAuditArtifacts[]): Promise<void> {
  const path = registryPath();
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, JSON.stringify(entries, null, 2), 'utf-8');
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
  const existing = await readRegistry();
  await writeRegistry(dedupeEntries([...existing, next]));
}

export async function listRegisteredAuditArtifacts(): Promise<RegisteredAuditArtifacts[]> {
  return dedupeEntries(await readRegistry());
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

  await writeFile(markdownPath, input.markdown, 'utf-8');
  await writeFile(jsonPath, JSON.stringify(input.jsonReport, null, 2), 'utf-8');
  await input.tracer.flush(tracePath);
  await writeFile(metricsPath, JSON.stringify(input.metrics, null, 2), 'utf-8');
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
          : finding.falsification?.status === 'confirmed' && !finding.excluded,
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
