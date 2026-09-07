import { createHash, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { TargetInspectionBroker, type InspectionPolicy } from '../../src/inspection/target-inspection.js';
import { getInspectionSession } from '../../src/inspection/inspection-session.js';
import { createFileTools, createScopedFileTools } from '../../src/utils/file-tools.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';
import type { RepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';

const roots: string[] = [];
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
async function fixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'argus-inspection-pages-'));
  roots.push(root);
  await mkdir(join(root, 'src'));
  return root;
}
function broker(root: string, limits: Partial<InspectionPolicy> = {}): TargetInspectionBroker {
  return new TargetInspectionBroker({ auditId: 'fresh-synthetic', roots: [{ id: 'repo', path: root, role: 'target', allowedDirectories: ['.'] }], ...limits });
}
function metadata(text: string): { complete: boolean; next_cursor?: string; page_matches?: number; counts?: string } {
  return JSON.parse(text.split('\nInspection: ').at(-1)!);
}

describe('bounded inspection completeness', () => {
  it.each([true, false])('preserves exact exclusions without denying same-name allowed files (scoped=%s)', async (scoped) => {
    const root = await fixture();
    await mkdir(join(root, 'src/nested'));
    await mkdir(join(root, 'src/node_modules'));
    const permitted = ['src/A.sol', 'src/nested/Denied.sol'];
    const denied = ['A.sol', 'src/Denied.sol'];
    for (const path of [...permitted, ...denied, 'src/node_modules/Hard.sol']) {
      await writeFile(join(root, path), 'contract Synthetic {}\n');
    }
    await symlink(join(root, 'src/Denied.sol'), join(root, 'src/Alias.sol'));
    await symlink(join(root, 'src/A.sol'), join(root, 'ExcludedAlias.sol'));
    denied.push('ExcludedAlias.sol');
    const policy: RepositoryAccessPolicy = { root, primary: new Set(permitted), evidence: new Set(),
      excluded: new Set(denied), scoped, scopeSource: 'synthetic-exact-exclusions' };
    await runWithAuditRuntimeState({ auditId: randomUUID(), routerEnabled: false }, async () => {
      const session = getInspectionSession(root, policy);
      const tools = createScopedFileTools(policy, session);
      const read = tools.find((tool) => tool.name === 'Read')!;
      const grep = tools.find((tool) => tool.name === 'Grep')!;
      for (const path of permitted) expect((await read.handler({ file_path: path, limit: 1 })).isError).not.toBe(true);
      for (const path of [...denied, 'src/Alias.sol', 'src/node_modules/Hard.sol']) {
        expect((await read.handler({ file_path: path, limit: 1 })).isError).toBe(true);
        expect((await grep.handler({ path, pattern: 'Synthetic' })).isError).toBe(true);
        expect((await session.broker.inspect({ operation: 'read', rootId: 'repo', relativePath: path })).status).toBe('rejected');
      }
      const glob = await tools.find((tool) => tool.name === 'Glob')!.handler({ pattern: '**/*.sol', path: 'src' });
      expect(glob.isError).not.toBe(true);
      expect(metadata(glob.content[0].text!).complete).toBe(true);
      expect(glob.content[0].text!.split('\nInspection: ')[0].split('\n')).toEqual(permitted);
      const inventory = await session.broker.inspect({ operation: 'enumerate', rootId: 'repo', relativeDir: 'src', recursive: false });
      expect(inventory.entries).not.toContain('Denied.sol');
      expect(inventory.entries).not.toContain('node_modules');
      const top = await session.broker.inspect({ operation: 'enumerate', rootId: 'repo', relativeDir: '.', recursive: false });
      expect(top.entries).not.toContain('A.sol');
    });
  });

  it('snapshots exact broker exclusions independently of caller mutation', async () => {
    const root = await fixture();
    await writeFile(join(root, 'src/Denied.sol'), 'contract Synthetic {}');
    const excludedFiles = ['src/Denied.sol'];
    const inspection = broker(root, { roots: [{ id: 'repo', path: root, role: 'target', excludedFiles }] });
    excludedFiles.length = 0;
    expect((await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Denied.sol' })).status).toBe('rejected');
  });

  it('resumes beyond the old match prefix and rejects changed query/source/session cursors', async () => {
    const root = await fixture();
    await writeFile(join(root, 'src/A.sol'), 'hit\n'.repeat(10_020));
    const inspection = broker(root);
    const request = { operation: 'search' as const, rootId: 'repo', files: ['src/A.sol'], pattern: 'hit', maxMatches: 173 };
    let cursor: string | undefined;
    let firstCursor: string | undefined;
    const lines: number[] = [];
    for (let pages = 0; pages < 100; pages++) {
      const page = await inspection.inspect({ ...request, cursor });
      expect(page.status).toBe('ok');
      lines.push(...(page.facts ?? []).map((fact) => fact.line!));
      firstCursor ??= page.nextCursor;
      if (page.complete) break;
      expect(page.nextCursor).toBeDefined();
      cursor = page.nextCursor;
    }
    expect(lines).toEqual(Array.from({ length: 10_020 }, (_, index) => index + 1));
    expect((await inspection.inspect({ ...request, pattern: 'other', cursor: firstCursor })).status).toBe('stale');
    expect((await broker(root).inspect({ ...request, cursor: firstCursor })).status).toBe('stale');
    await writeFile(join(root, 'src/A.sol'), 'hit\n'.repeat(10_019) + 'new\n');
    const changed = await inspection.inspect({ ...request, cursor: firstCursor });
    expect(changed.status).toBe('stale');
    expect(changed.facts).toBeUndefined();
  });

  it('paginates filtered namespaces and invalidates additions without stopping at page size', async () => {
    const root = await fixture();
    for (let index = 0; index < 12; index++) await writeFile(join(root, `src/A${index.toString().padStart(2, '0')}.sol`), 'contract Synthetic {}');
    const inspection = broker(root, { maxEntries: 3 });
    const request = { operation: 'enumerate' as const, rootId: 'repo', relativeDir: 'src', recursive: true, pattern: '*.sol' };
    const first = await inspection.inspect(request);
    expect(first.entries).toHaveLength(3);
    expect(first.complete).toBe(false);
    const second = await inspection.inspect({ ...request, cursor: first.nextCursor });
    expect(second.entries).toEqual(['src/A03.sol', 'src/A04.sol', 'src/A05.sol']);
    await writeFile(join(root, 'src/Z.sol'), 'contract Synthetic {}');
    expect((await inspection.inspect({ ...request, cursor: first.nextCursor })).status).toBe('stale');
  });

  it('reads a bounded late range from a large source with full-source hash and absolute lines', async () => {
    const root = await fixture();
    const content = 'padding\n'.repeat(80_000) + 'selected\n';
    await writeFile(join(root, 'src/Large.sol'), content);
    const page = await broker(root).inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Large.sol', startLine: 80_001, lineLimit: 1, maxBytes: 64 });
    expect(page.status).toBe('ok');
    expect(page.excerpt).toBe('80001\tselected');
    expect(page.sourceHash).toBe(createHash('sha256').update(content).digest('hex'));
    expect(page.bytes).toBe(Buffer.byteLength(content));
    expect(page.range?.startByte).toBe(640_000);
  });

  it('reassembles a multibyte long line from byte pages and rejects stale read identity', async () => {
    const root = await fixture();
    const content = '😀abc'.repeat(100_000);
    await writeFile(join(root, 'src/Long.sol'), content);
    const inspection = broker(root);
    const parts: string[] = [];
    let byteOffset = 0;
    const sourceHash = createHash('sha256').update(content).digest('hex');
    for (let pages = 0; pages < 20; pages++) {
      const page = await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Long.sol', byteOffset, maxBytes: 65_535, sourceHash });
      expect(page.status).toBe('ok');
      expect(page.excerpt).not.toContain('�');
      parts.push(page.excerpt!);
      if (page.complete) break;
      expect(page.range!.nextByteOffset).toBeGreaterThan(byteOffset);
      byteOffset = page.range!.nextByteOffset!;
    }
    expect(parts.join('')).toBe(content);
    await writeFile(join(root, 'src/Long.sol'), 'changed');
    expect((await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Long.sol', byteOffset: 0, sourceHash })).status).toBe('stale');
  });

  it('preserves BOM/CRLF byte identities and rejects an offset inside a UTF8 code point', async () => {
    const root = await fixture();
    const content = '\uFEFFα\r\nβ';
    await writeFile(join(root, 'src/Unicode.sol'), content);
    const inspection = broker(root);
    const line = await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Unicode.sol', startLine: 2, lineLimit: 1 });
    expect(line.excerpt).toBe('2\tβ');
    expect(line.range?.startByte).toBe(7);
    const fragment = await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Unicode.sol', byteOffset: 0 });
    expect(fragment.excerpt).toBe(content);
    const split = await inspection.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Unicode.sol', byteOffset: 4 });
    expect(split.status).toBe('rejected');
    expect(split.excerpt).toBeUndefined();
  });

  it.each(['content', 'count', 'files_with_matches'])('exposes resumable omission metadata in Grep %s mode', async (output_mode) => {
    const root = await fixture();
    await writeFile(join(root, 'src/A.sol'), 'hit hit hit');
    const grep = createFileTools(root).find((tool) => tool.name === 'Grep')!;
    const request = { pattern: 'hit', path: 'src/A.sol', output_mode, head_limit: 2 };
    const first = await grep.handler(request);
    const info = metadata(first.content[0].text!);
    expect(info).toMatchObject({ complete: false, page_matches: 2, counts: 'page-local' });
    expect(info.next_cursor).toBeDefined();
    const second = await grep.handler({ ...request, cursor: info.next_cursor });
    expect(metadata(second.content[0].text!)).toMatchObject({ complete: true, page_matches: 1 });
  });

  it('reports hard scan and cursor-capacity ceilings without claiming completeness', async () => {
    const root = await fixture();
    await writeFile(join(root, 'src/A.sol'), 'hit '.repeat(10));
    const capped = broker(root, { maxSourceScanBytes: 4 });
    expect((await capped.inspect({ operation: 'search', rootId: 'repo', files: ['src/A.sol'], pattern: 'hit' })).status).toBe('too_large');
    const inspection = broker(root, { maxCursorStates: 1 });
    const request = { operation: 'search' as const, rootId: 'repo', files: ['src/A.sol'], pattern: 'hit', maxMatches: 1 };
    const first = await inspection.inspect(request);
    const second = await inspection.inspect({ ...request, cursor: first.nextCursor });
    expect(second.complete).toBe(false);
    expect(second.nextCursor).toBeUndefined();
    expect(second.diagnostics).toContain('cursor-capacity-limit');
  });

  it('shares audit sessions across tool factories but not audits, and enforces scope in the broker', async () => {
    const root = await fixture();
    await writeFile(join(root, 'src/A.sol'), 'hit hit hit');
    await writeFile(join(root, 'src/Denied.sol'), 'denied');
    const policy: RepositoryAccessPolicy = { root, primary: new Set(['src/A.sol']), evidence: new Set(), excluded: new Set(), scoped: true, scopeSource: 'synthetic' };
    let cursor: string | undefined;
    const request = { pattern: 'hit', head_limit: 1, output_mode: 'content' };
    await runWithAuditRuntimeState({ auditId: 'same-label', routerEnabled: false }, async () => {
      const session = getInspectionSession(root, policy);
      expect(getInspectionSession(root, policy)).toBe(session);
      expect(Object.isFrozen(session)).toBe(true);
      const first = await createScopedFileTools(policy).find((tool) => tool.name === 'Grep')!.handler(request);
      cursor = metadata(first.content[0].text!).next_cursor;
      const next = await createScopedFileTools(policy).find((tool) => tool.name === 'Grep')!.handler({ ...request, cursor });
      expect(next.isError).not.toBe(true);
      expect((await session.broker.inspect({ operation: 'read', rootId: 'repo', relativePath: 'src/Denied.sol' })).status).toBe('rejected');
    });
    await runWithAuditRuntimeState({ auditId: 'same-label', routerEnabled: false }, async () => {
      const next = await createScopedFileTools(policy).find((tool) => tool.name === 'Grep')!.handler({ ...request, cursor });
      expect(next.isError).toBe(true);
      expect(next.content[0].text).toContain('stale');
    });
  });
});
