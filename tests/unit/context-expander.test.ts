import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { expandContext } from '../../src/context/context-expander.js';
import { extractCallGraph, type CallGraph, type FileContent } from '../../src/context/deterministic.js';

const tempRoots: string[] = [];

afterEach(async () => {
  for (const root of tempRoots.splice(0)) {
    await rm(root, { recursive: true, force: true });
  }
});

async function makeRepo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'argus-context-expander-'));
  tempRoots.push(root);
  for (const [relativePath, content] of Object.entries(files)) {
    const target = join(root, relativePath);
    await mkdir(join(target, '..'), { recursive: true });
    await writeFile(target, content, 'utf-8');
  }
  return root;
}

function readerForRepo(root: string) {
  return async (path: string, maxBytes: number) => {
    const content = await readFile(join(root, path), 'utf8');
    const bytes = Buffer.byteLength(content, 'utf8');
    return bytes > maxBytes
      ? { ok: false as const, reason: 'too-large' }
      : { ok: true as const, content, bytes };
  };
}

function emptyGraph(overrides: Partial<CallGraph> = {}): CallGraph {
  return { edges: [], stateAccesses: [], functions: [], guards: [], ...overrides };
}

describe('expandContext materialization and bounds', () => {
  it('does not expand import-shaped comments or runtime-artifact paths', async () => {
    const selected: FileContent = {
      path: 'src/A.sol',
      content: [
        '// import "./Commented.sol";',
        'import "../manual-run/Injected.sol";',
        'contract A {}',
      ].join('\n'),
      chars: 83,
    };
    const repo = await makeRepo({
      'src/A.sol': selected.content,
      'src/Commented.sol': 'contract Commented {}',
      'manual-run/Injected.sol': 'contract Injected {}',
    });

    const result = await expandContext(
      [selected],
      ['src/A.sol', 'src/Commented.sol', 'manual-run/Injected.sol'],
      readerForRepo(repo),
      emptyGraph(),
      'evm',
    );
    expect(result.additionalFiles).toEqual([]);
  });

  it('enforces a per-file byte cap separately from the total character budget', async () => {
    const selected: FileContent = {
      path: 'src/A.sol',
      content: 'import "./Large.sol"; contract A {}',
      chars: 35,
    };
    const repo = await makeRepo({
      'src/A.sol': selected.content,
      'src/Large.sol': 'x'.repeat(65),
    });
    const result = await expandContext(
      [selected], ['src/A.sol', 'src/Large.sol'], readerForRepo(repo), emptyGraph(), 'evm',
      { maxAdditionalChars: 1000, maxAdditionalFileBytes: 64 },
    );
    expect(result.additionalFiles).toEqual([]);
    expect(result.truncated).toBe(true);
  });

  it('returns contained dependency bytes and enforces maxAdditionalChars', async () => {
    const dependency = 'library B { function f() internal {} }';
    const selected: FileContent = {
      path: 'src/A.sol',
      content: 'import "./B.sol"; contract A {}',
      chars: 33,
    };
    const repo = await makeRepo({
      'src/A.sol': selected.content,
      'src/B.sol': dependency,
    });

    const bounded = await expandContext(
      [selected],
      ['src/A.sol', 'src/B.sol'],
      readerForRepo(repo),
      emptyGraph(),
      'evm',
      { maxAdditionalChars: dependency.length - 1 },
    );
    expect(bounded.additionalFiles).toEqual([]);
    expect(bounded.totalChars).toBe(0);
    expect(bounded.truncated).toBe(true);

    const accepted = await expandContext(
      [selected],
      ['src/A.sol', 'src/B.sol'],
      readerForRepo(repo),
      emptyGraph(),
      'evm',
      { maxAdditionalChars: dependency.length },
    );
    expect(accepted.additionalFiles).toEqual([expect.objectContaining({
      path: 'src/B.sol',
      ring: 2,
      content: dependency,
      chars: dependency.length,
    })]);
    expect(accepted.totalChars).toBe(dependency.length);
    expect(accepted.truncated).toBe(false);
  });

  it('honors maxRing3Depth when following state dependencies', async () => {
    const files = {
      'src/A.sol': 'contract A {}',
      'src/B.sol': 'contract B {}',
      'src/C.sol': 'contract C {}',
    };
    const repo = await makeRepo(files);
    const selected: FileContent = { path: 'src/A.sol', content: files['src/A.sol'], chars: files['src/A.sol'].length };
    const graph = emptyGraph({
      stateAccesses: [
        { file: 'src/A.sol', function: 'readX', line: 1, state: 'x', accessType: 'read' },
        { file: 'src/B.sol', function: 'writeXReadY', line: 1, state: 'x', accessType: 'write' },
        { file: 'src/B.sol', function: 'writeXReadY', line: 1, state: 'y', accessType: 'read' },
        { file: 'src/C.sol', function: 'writeY', line: 1, state: 'y', accessType: 'write' },
      ],
      functions: [
        { name: 'readX', file: 'src/A.sol', startLine: 1, endLine: 1, containingType: 'A', visibility: 'public', params: [] },
        { name: 'writeXReadY', file: 'src/B.sol', startLine: 1, endLine: 1, containingType: 'B', visibility: 'public', params: [] },
        { name: 'writeY', file: 'src/C.sol', startLine: 1, endLine: 1, containingType: 'C', visibility: 'public', params: [] },
      ],
    });

    const depthOne = await expandContext(
      [selected], Object.keys(files), readerForRepo(repo), graph, 'evm', { maxRing3Depth: 1 },
    );
    expect(depthOne.additionalFiles.map((file) => file.path)).toEqual(['src/B.sol']);

    const depthTwo = await expandContext(
      [selected], Object.keys(files), readerForRepo(repo), graph, 'evm', { maxRing3Depth: 2 },
    );
    expect(depthTwo.additionalFiles.map((file) => file.path)).toEqual(['src/B.sol', 'src/C.sol']);
  });

  it('recomputes Ring-2 state accesses before materializing a Ring-3 writer', async () => {
    const contents = {
      'src/A.sol': [
        'import "./B.sol";',
        'contract A {',
        '  function readBalances() external { uint256 value = balances; }',
        '}',
      ].join('\n'),
      'src/B.sol': [
        'contract B {',
        '  function writeBalancesReadReserves() external {',
        '    balances = 1;',
        '    uint256 value = reserves;',
        '  }',
        '}',
      ].join('\n'),
      'src/C.sol': [
        'contract C {',
        '  function writeReserves() external { reserves = 1; }',
        '}',
      ].join('\n'),
    };
    const repo = await makeRepo(contents);
    const selected: FileContent = {
      path: 'src/A.sol',
      content: contents['src/A.sol'],
      chars: contents['src/A.sol'].length,
    };
    const c: FileContent = {
      path: 'src/C.sol',
      content: contents['src/C.sol'],
      chars: contents['src/C.sol'].length,
    };

    const result = await expandContext(
      [selected], Object.keys(contents), readerForRepo(repo), extractCallGraph([selected, c]), 'evm',
      { maxRing3Depth: 2 },
    );
    expect(result.additionalFiles.map((file) => [file.path, file.ring])).toEqual([
      ['src/B.sol', 2],
      ['src/C.sol', 3],
    ]);
  });
});
