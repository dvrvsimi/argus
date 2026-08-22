import { mkdir } from 'fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'path';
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

/** The sole repository-local root for acquired audit targets. */
export function vulnerableReposDir(): string {
  return join(repoRoot(), 'test', 'vulnerable-repos');
}

/**
 * Return the first acquisition-group directory beneath an acquisition root.
 * Binding that directory itself is forbidden; deeper target checkouts remain
 * valid because the inspection broker compares forbidden roots by equality.
 */
export function acquisitionGroupRootFor(targetPath: string, acquisitionRoot: string): string | undefined {
  const root = resolve(acquisitionRoot);
  const target = resolve(targetPath);
  const rel = relative(root, target);
  if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return undefined;
  const first = rel.split(sep)[0];
  return first ? join(root, first) : undefined;
}

/** Immunefi acquisitions are grouped separately from operator-supplied targets. */
export function immunefiAcquisitionDir(): string {
  return join(vulnerableReposDir(), 'immunefi');
}

function safeAcquisitionId(auditId: string): string {
  const value = auditId.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(value) || value === '.' || value === '..') {
    throw new Error('Acquisition audit ID must be a safe repository-local path segment');
  }
  return value;
}

/**
 * Per-audit acquisition group. Kept under test/vulnerable-repos by policy;
 * reports and runtime stores must never contain target source material.
 */
export function acquiredCodeDir(auditId?: string): string {
  return auditId
    ? join(immunefiAcquisitionDir(), safeAcquisitionId(auditId))
    : immunefiAcquisitionDir();
}

export async function ensureRuntimeScaffold(): Promise<void> {
  await mkdir(reportsDir(), { recursive: true });
  await mkdir(generatedProbesDir(), { recursive: true });
  await mkdir(memoryDir(), { recursive: true });
  await mkdir(blackboardsDir(), { recursive: true });
  await mkdir(manualRunDir(), { recursive: true });
}
