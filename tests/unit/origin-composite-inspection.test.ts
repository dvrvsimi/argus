import { afterEach, describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  createAuditTargetInspection,
  getAllInspectedFiles,
  prepareExplicitScopeInspection,
} from '../../src/orchestrator-v2.js';

const disposableRoots: string[] = [];

async function disposableRoot(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'argus-origin-scope-'));
  disposableRoots.push(root);
  return root;
}

afterEach(async () => {
  await Promise.all(disposableRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('explicit composite-corpus inspection', () => {
  it('admits an acquisition group only through an exact resolved file allowlist', async () => {
    const root = await disposableRoot();
    const acquisitionRoot = join(root, 'acquired');
    const group = join(acquisitionRoot, 'Origin');
    const scopedFiles = [
      'alpha/contracts/A.sol',
      'beta/src/B.sol',
      'gamma/program/src/C.rs',
    ];
    const undeclaredFile = 'beta/src/Undeclared.sol';
    for (const file of [...scopedFiles, undeclaredFile]) {
      await mkdir(join(group, file, '..'), { recursive: true });
      await writeFile(join(group, file), file.endsWith('.rs') ? 'pub fn checked() {}' : 'contract Checked {}');
    }

    const prepared = await prepareExplicitScopeInspection(group, scopedFiles.join('\n'), {
      auditId: 'synthetic-origin-scope',
      vulnerableAcquisitionRoot: acquisitionRoot,
    });

    expect(prepared.resolution.inScope).toEqual(scopedFiles);
    expect([...prepared.inventory]).toEqual(scopedFiles);
    const allowed = await prepared.inspection.inspect({
      operation: 'read', rootId: 'repo', relativePath: scopedFiles[0],
    });
    const undeclared = await prepared.inspection.inspect({
      operation: 'read', rootId: 'repo', relativePath: undeclaredFile,
    });
    expect(allowed.status).toBe('ok');
    expect(undeclared.status).toBe('rejected');
  });

  it('keeps an acquisition group and acquisition root rejected without an exact scope', async () => {
    const root = await disposableRoot();
    const acquisitionRoot = join(root, 'acquired');
    const group = join(acquisitionRoot, 'Origin');
    await mkdir(group, { recursive: true });

    const groupBroker = createAuditTargetInspection(group, 'synthetic-unscoped-group', {
      vulnerableAcquisitionRoot: acquisitionRoot,
    });
    const rootBroker = createAuditTargetInspection(acquisitionRoot, 'synthetic-acquisition-root', {
      allowedFiles: ['Origin/alpha/contracts/A.sol'],
      vulnerableAcquisitionRoot: acquisitionRoot,
    });
    expect((await groupBroker.inspect({ operation: 'metadata', rootId: 'repo' })).status).toBe('rejected');
    expect((await rootBroker.inspect({ operation: 'metadata', rootId: 'repo' })).status).toBe('rejected');
  });

  it('rejects glob-bearing group scope before granting broker authority', async () => {
    const root = await disposableRoot();
    const acquisitionRoot = join(root, 'acquired');
    const group = join(acquisitionRoot, 'Origin');
    await mkdir(group, { recursive: true });

    await expect(prepareExplicitScopeInspection(group, 'alpha/**/*.sol', {
      auditId: 'synthetic-globbed-group-scope',
      vulnerableAcquisitionRoot: acquisitionRoot,
    })).rejects.toThrow('exact file paths');
  });

  it('expands a child-checkout glob only through a brokered inventory snapshot', async () => {
    const root = await disposableRoot();
    const acquisitionRoot = join(root, 'acquired');
    const checkout = join(acquisitionRoot, 'Origin', 'alpha');
    await mkdir(join(checkout, 'contracts'), { recursive: true });
    await mkdir(join(checkout, 'notes'), { recursive: true });
    await writeFile(join(checkout, 'contracts', 'A.sol'), 'contract A {}');
    await writeFile(join(checkout, 'notes', 'Undeclared.md'), 'synthetic note');

    const prepared = await prepareExplicitScopeInspection(checkout, 'contracts/*.sol', {
      auditId: 'synthetic-child-glob-scope',
      vulnerableAcquisitionRoot: acquisitionRoot,
    });

    expect([...prepared.inventory]).toEqual(['contracts/A.sol']);
    expect((await prepared.inspection.inspect({
      operation: 'read', rootId: 'repo', relativePath: 'notes/Undeclared.md',
    })).status).toBe('rejected');
  });

  it('consumes deterministic inventory pages until the exact snapshot is complete', async () => {
    const root = await disposableRoot();
    const acquisitionRoot = join(root, 'acquired');
    const group = join(acquisitionRoot, 'Origin');
    const files = Array.from({ length: 600 }, (_, index) =>
      `tree-${String(index).padStart(3, '0')}/contracts/${'x'.repeat(145)}-${index}.sol`
    );
    await Promise.all(files.map(async (file) => {
      await mkdir(join(group, file, '..'), { recursive: true });
      await writeFile(join(group, file), 'contract Synthetic {}');
    }));
    const broker = createAuditTargetInspection(group, 'synthetic-paginated-scope', {
      allowedFiles: files,
      vulnerableAcquisitionRoot: acquisitionRoot,
    });

    expect(await getAllInspectedFiles(broker)).toEqual([...files].sort());
  });
});
