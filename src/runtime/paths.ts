import { mkdir } from 'fs/promises';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

export function repoRoot(): string {
  let base = __dirname;
  if (base.includes('/dist/')) {
    base = base.replace(/\/dist\/src\/runtime\b/, '');
  } else {
    base = base.replace(/\/src\/runtime\b/, '');
  }
  return base;
}

export function runtimePath(...segments: string[]): string {
  const override = process.env.ARGUS_RUNTIME_ROOT?.trim();
  return join(override || repoRoot(), ...segments);
}

export function reportsDir(): string {
  return runtimePath('reports');
}

export function generatedProbesDir(auditId?: string): string {
  return auditId
    ? runtimePath('reports', 'generated-probes', auditId)
    : runtimePath('reports', 'generated-probes');
}

export function memoryDir(): string {
  return runtimePath('data', 'memory');
}

export function blackboardsDir(): string {
  return runtimePath('data', 'memory', 'blackboards');
}

export function manualRunDir(): string {
  return runtimePath('manual-run');
}

export function acquiredCodeDir(auditId?: string): string {
  return auditId
    ? runtimePath('reports', 'acquired-code', auditId)
    : runtimePath('reports', 'acquired-code');
}

export async function ensureRuntimeScaffold(): Promise<void> {
  await mkdir(reportsDir(), { recursive: true });
  await mkdir(generatedProbesDir(), { recursive: true });
  await mkdir(acquiredCodeDir(), { recursive: true });
  await mkdir(memoryDir(), { recursive: true });
  await mkdir(blackboardsDir(), { recursive: true });
  await mkdir(manualRunDir(), { recursive: true });
}
