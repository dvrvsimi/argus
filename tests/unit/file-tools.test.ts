import { mkdtemp, writeFile } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';
import { describe, expect, it } from 'vitest';
import { createFileTools } from '../../src/utils/file-tools.js';

function toolByName(name: string) {
  const dirTools = createFileTools('/tmp');
  const tool = dirTools.find((entry) => entry.name === name);
  if (!tool) throw new Error(`missing tool ${name}`);
  return tool;
}

describe('repo-bounded file tools', () => {
  it('marks repository inspection tools as read-only', () => {
    expect(createFileTools('/tmp').map((tool) => [tool.name, tool.effect])).toEqual([
      ['Read', 'read-only'],
      ['Grep', 'read-only'],
      ['Glob', 'read-only'],
    ]);
  });

  it('allows reads inside the audited repository', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-file-tools-'));
    await writeFile(join(repo, 'Contract.sol'), 'contract Contract {}\n', 'utf-8');
    const read = createFileTools(repo).find((entry) => entry.name === 'Read') ?? toolByName('Read');

    const result = await read.handler({ file_path: 'Contract.sol' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('contract Contract');
  });

  it('rejects absolute reads outside the audited repository', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-file-tools-'));
    const read = createFileTools(repo).find((entry) => entry.name === 'Read') ?? toolByName('Read');

    const result = await read.handler({ file_path: '/etc/passwd' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('escapes audited repository');
  });

  it('rejects parent-directory traversal outside the audited repository', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-file-tools-'));
    const grep = createFileTools(repo).find((entry) => entry.name === 'Grep') ?? toolByName('Grep');

    const result = await grep.handler({ pattern: 'root', path: '..' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('escapes audited repository');
  });
});
