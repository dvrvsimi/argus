import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  planAuditCrashTracePath,
  planAuditOutputPaths,
  writeAuditOutputs,
} from '../../src/report/output.js';
import { listKnownReportJsonPaths, listRegisteredAuditArtifacts } from '../../src/report/registry.js';
import type { Tracer } from '../../src/trace/tracer.js';
import {
  auditCache,
  getAuditFromCacheOrDisk,
  listPersistedAuditIds,
} from '../../src/mcp/tools/audit.js';

describe('report output registry', () => {
  let runtimeRoot = '';
  const previousRuntimeRoot = process.env.ARGUS_RUNTIME_ROOT;

  beforeEach(async () => {
    runtimeRoot = await mkdtemp(join(tmpdir(), 'argus-report-registry-'));
    process.env.ARGUS_RUNTIME_ROOT = runtimeRoot;
    auditCache.clear();
  });

  afterEach(async () => {
    auditCache.clear();
    if (previousRuntimeRoot === undefined) delete process.env.ARGUS_RUNTIME_ROOT;
    else process.env.ARGUS_RUNTIME_ROOT = previousRuntimeRoot;
    if (runtimeRoot) await rm(runtimeRoot, { recursive: true, force: true });
  });

  it('derives sibling artifacts safely when the requested output path is json', async () => {
    const outputPath = join(runtimeRoot, 'custom', 'audit-output.json');
    const tracer = {
      flush: async (tracePath: string) => {
        await writeFile(tracePath, '{"trace":true}', 'utf-8');
      },
    } as unknown as Tracer;

    const outputs = await writeAuditOutputs({
      auditId: 'audit-custom-output',
      outputPath,
      markdown: '# Audit report',
      jsonReport: {
        audit_id: 'audit-custom-output',
        target: '/tmp/repo',
        findings: [{
          id: 'F-1',
          falsification: { status: 'confirmed' },
          excluded: false,
        }],
        findings_by_status: { confirmed: ['F-1'] },
      },
      metrics: { ok: true },
      tracer,
    });

    expect(outputs.jsonPath).toBe(outputPath);
    expect(outputs.markdownPath).toBe(join(runtimeRoot, 'custom', 'audit-output.md'));
    expect(outputs.tracePath).toBe(join(runtimeRoot, 'custom', 'audit-output.trace.json'));
    expect(outputs.metricsPath).toBe(join(runtimeRoot, 'custom', 'audit-output.metrics.json'));

    expect(await readFile(outputs.markdownPath, 'utf-8')).toContain('# Audit report');
    expect((await listKnownReportJsonPaths()).sort()).toContain(outputPath);
  });

  it('derives a distinct crash trace for extensionless and known-suffix outputs', () => {
    const extensionless = join(runtimeRoot, 'custom', 'audit-output');
    expect(planAuditCrashTracePath('audit-crash', extensionless))
      .toBe(`${extensionless}.crash-trace.json`);
    expect(planAuditCrashTracePath('audit-crash', `${extensionless}.markdown`))
      .toBe(`${extensionless}.crash-trace.json`);
    expect(planAuditCrashTracePath('audit-crash', `${extensionless}.trace.json`))
      .toBe(`${extensionless}.crash-trace.json`);
    expect(planAuditCrashTracePath('audit-crash', extensionless)).not.toBe(extensionless);
  });

  it('publishes no output files when staging the trace fails', async () => {
    const outputPath = join(runtimeRoot, 'staging-failure', 'audit-output');
    const planned = planAuditOutputPaths('audit-stage-failure', outputPath);
    const tracer = {
      flush: vi.fn(async () => { throw new Error('synthetic trace failure'); }),
      clear: vi.fn(),
    } as unknown as Tracer;

    await expect(writeAuditOutputs({
      auditId: 'audit-stage-failure',
      outputPath,
      markdown: '# should not publish',
      jsonReport: { audit_id: 'audit-stage-failure' },
      metrics: { ok: false },
      tracer,
    })).rejects.toThrow('synthetic trace failure');

    for (const path of Object.values(planned)) {
      await expect(stat(path)).rejects.toThrow();
    }
    expect(tracer.clear).not.toHaveBeenCalled();
  });

  it('restores an existing artifact set when registry commit fails', async () => {
    const outputPath = join(runtimeRoot, 'rollback', 'audit-output');
    const planned = planAuditOutputPaths('audit-rollback', outputPath);
    await mkdir(join(runtimeRoot, 'rollback'), { recursive: true });
    const prior = new Map<string, string>();
    for (const [name, path] of Object.entries(planned)) {
      const content = `prior-${name}`;
      prior.set(path, content);
      await writeFile(path, content, 'utf-8');
    }

    const blockedRuntimeRoot = join(runtimeRoot, 'not-a-directory');
    await writeFile(blockedRuntimeRoot, 'block registry mkdir', 'utf-8');
    process.env.ARGUS_RUNTIME_ROOT = blockedRuntimeRoot;
    const tracer = {
      flush: async (tracePath: string) => { await writeFile(tracePath, '{"new":true}', 'utf-8'); },
      clear: vi.fn(),
    } as unknown as Tracer;

    await expect(writeAuditOutputs({
      auditId: 'audit-rollback',
      outputPath,
      markdown: '# replacement',
      jsonReport: { audit_id: 'audit-rollback' },
      metrics: { ok: true },
      tracer,
    })).rejects.toThrow();

    for (const path of Object.values(planned)) {
      expect(await readFile(path, 'utf-8')).toBe(prior.get(path));
    }
    expect(tracer.clear).not.toHaveBeenCalled();
  });

  it('makes non-default report paths discoverable to MCP persisted-audit lookup', async () => {
    const tracer = {
      flush: async (tracePath: string) => {
        await writeFile(tracePath, '{"trace":true}', 'utf-8');
      },
    } as unknown as Tracer;

    await writeAuditOutputs({
      auditId: 'audit-mcp-registry',
      outputPath: join(runtimeRoot, 'external', 'persisted-report.md'),
      markdown: '# Persisted report',
      jsonReport: {
        audit_id: 'audit-mcp-registry',
        target: '/tmp/repo',
        findings: [{
          id: 'F-2',
          falsification: { status: 'confirmed' },
          excluded: false,
        }],
        findings_by_status: { confirmed: ['F-2'] },
      },
      metrics: { ok: true },
      tracer,
    });

    expect(await listPersistedAuditIds()).toContain('audit-mcp-registry');
    const loaded = await getAuditFromCacheOrDisk('audit-mcp-registry');
    expect(loaded?.reportMarkdown).toContain('Persisted report');
    expect(loaded?.confirmedFindings).toHaveLength(1);
  });

  it('preserves explicit .markdown report paths for persisted-audit lookup', async () => {
    const tracer = {
      flush: async (tracePath: string) => {
        await writeFile(tracePath, '{"trace":true}', 'utf-8');
      },
    } as unknown as Tracer;

    const outputPath = join(runtimeRoot, 'external', 'persisted-report.markdown');
    await writeAuditOutputs({
      auditId: 'audit-markdown-registry',
      outputPath,
      markdown: '# Markdown extension report',
      jsonReport: {
        audit_id: 'audit-markdown-registry',
        target: '/tmp/repo',
        findings: [{
          id: 'F-3',
          falsification: { status: 'confirmed' },
          excluded: false,
        }],
        findings_by_status: { confirmed: ['F-3'] },
      },
      metrics: { ok: true },
      tracer,
    });

    const loaded = await getAuditFromCacheOrDisk('audit-markdown-registry');
    expect(loaded?.reportPath).toBe(outputPath);
    expect(loaded?.reportMarkdown).toContain('Markdown extension report');
  });

  it('registers concurrent outputs as independent atomic entries', async () => {
    const tracer = {
      flush: async (tracePath: string) => {
        await writeFile(tracePath, '{"trace":true}', 'utf-8');
      },
    } as unknown as Tracer;

    await Promise.all(Array.from({ length: 12 }, (_, index) => writeAuditOutputs({
      auditId: `audit-concurrent-${index}`,
      outputPath: join(runtimeRoot, 'concurrent', `report-${index}.md`),
      markdown: `# Report ${index}`,
      jsonReport: { audit_id: `audit-concurrent-${index}`, target: '/tmp/repo', findings: [] },
      metrics: { index },
      tracer,
    })));

    const registered = await listRegisteredAuditArtifacts();
    expect(registered.filter((entry) => entry.auditId.startsWith('audit-concurrent-'))).toHaveLength(12);
    const entryFiles = await readdir(join(runtimeRoot, 'data', 'reports', 'artifacts.d'));
    expect(entryFiles.filter((name) => name.endsWith('.json'))).toHaveLength(12);
  });
});
