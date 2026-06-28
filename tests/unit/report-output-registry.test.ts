import { mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { writeAuditOutputs } from '../../src/report/output.js';
import { listKnownReportJsonPaths } from '../../src/report/registry.js';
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
    } as any;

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

  it('makes non-default report paths discoverable to MCP persisted-audit lookup', async () => {
    const tracer = {
      flush: async (tracePath: string) => {
        await writeFile(tracePath, '{"trace":true}', 'utf-8');
      },
    } as any;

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
    } as any;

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
});
