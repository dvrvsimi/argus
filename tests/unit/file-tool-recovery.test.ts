import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { createScopedFileTools } from '../../src/utils/file-tools.js';
import type { RepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';

const disposable: string[] = [];
afterEach(async () => { await Promise.all(disposable.splice(0).map(path => rm(path, { recursive: true, force: true }))); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'argus-query-correction-'));
  disposable.push(root);
  await mkdir(join(root, 'src'));
  await writeFile(join(root, 'src/Long.sol'), 'x'.repeat(70_000));
  await writeFile(join(root, 'src/Other.sol'), 'synthetic needle\n');
  const policy: RepositoryAccessPolicy = { root, primary: new Set(['src/Long.sol', 'src/Other.sol']),
    evidence: new Set(), excluded: new Set(['src/Denied.sol']), scoped: true, scopeSource: randomUUID() };
  const tools = createScopedFileTools(policy);
  return { root, read: tools.find(tool => tool.name === 'Read')!, grep: tools.find(tool => tool.name === 'Grep')! };
}

describe('bounded file query correction', () => {
  it('corrects an oversized line with a nonempty byte range of the same source without claiming complete coverage', async () => {
    const f = await fixture();
    const oversized = await f.read.handler({ file_path: 'src/Long.sol', limit: 1 });
    expect(oversized.isError).toBe(true);
    expect(oversized.inspectionRecovery?.state).toBe('retry');
    const range = await f.read.handler({ file_path: 'src/Long.sol', byte_offset: 0, max_bytes: 64 });
    expect(range.isError).not.toBe(true);
    expect(range.inspectionRecovery).toEqual({ key: oversized.inspectionRecovery!.key, state: 'resolved' });
    expect(range.content[0].text).toContain('"complete":false');
    const empty = await f.read.handler({ file_path: 'src/Long.sol', byte_offset: 90_000 });
    expect(empty.inspectionRecovery).toBeUndefined();
    const other = await f.read.handler({ file_path: 'src/Other.sol' });
    expect(other.inspectionRecovery?.key).not.toBe(oversized.inspectionRecovery?.key);
    await writeFile(join(f.root, 'src/Long.sol'), 'changed source\n');
    const changed = await f.read.handler({ file_path: 'src/Long.sol' });
    expect(changed.inspectionRecovery?.key).not.toBe(oversized.inspectionRecovery?.key);
  });

  it('corrects unsupported Grep options only for the same source query', async () => {
    const f = await fixture();
    const query = { pattern: 'needle', path: 'src/Other.sol' };
    const invalid = await f.grep.handler({ ...query, context: 1 });
    expect(invalid.isError).toBe(true);
    expect(invalid.inspectionRecovery?.state).toBe('retry');
    const corrected = await f.grep.handler(query);
    expect(corrected.inspectionRecovery).toEqual({ key: invalid.inspectionRecovery!.key, state: 'resolved' });
    const other = await f.grep.handler({ ...query, pattern: 'different' });
    expect(other.inspectionRecovery?.key).not.toBe(invalid.inspectionRecovery?.key);
  });

  it('does not classify denied, stale, malformed or unavailable evidence as query correction', async () => {
    const f = await fixture();
    const denied = await f.read.handler({ file_path: 'src/Denied.sol' });
    const stale = await f.read.handler({ file_path: 'src/Other.sol', source_hash: '0'.repeat(64) });
    const missing = await f.read.handler({ file_path: 'src/Missing.sol' });
    const malformed = await f.grep.handler({ pattern: '[', path: 'src/Other.sol' });
    for (const result of [denied, stale, missing, malformed]) {
      expect(result.isError).toBe(true);
      expect(result.inspectionRecovery).toBeUndefined();
    }
  });
});
