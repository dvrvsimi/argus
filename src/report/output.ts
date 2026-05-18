import { existsSync } from 'fs';
import { mkdir, writeFile } from 'fs/promises';
import { dirname, join, resolve } from 'path';

import { reportsDir } from '../runtime/paths.js';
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

export async function writeAuditOutputs(input: WriteAuditOutputInput): Promise<AuditOutputPaths> {
  const markdownPath = input.outputPath ?? join(reportsDir(), `${input.auditId}-report.md`);
  const outputDir = resolve(dirname(markdownPath));
  if (!existsSync(outputDir)) {
    await mkdir(outputDir, { recursive: true });
  }

  const jsonPath = markdownPath.replace(/\.\w+$/, '.json');
  const tracePath = markdownPath.replace(/\.\w+$/, '.trace.json');
  const metricsPath = markdownPath.replace(/\.\w+$/, '.metrics.json');

  await writeFile(markdownPath, input.markdown, 'utf-8');
  await writeFile(jsonPath, JSON.stringify(input.jsonReport, null, 2), 'utf-8');
  await input.tracer.flush(tracePath);
  await writeFile(metricsPath, JSON.stringify(input.metrics, null, 2), 'utf-8');

  return {
    markdownPath,
    jsonPath,
    tracePath,
    metricsPath,
  };
}
