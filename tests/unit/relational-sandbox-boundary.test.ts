import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { extractRepoSemanticGraph } from '../../src/context/relational/extractor/slither-semantic.js';
import { extractRepoCallGraph } from '../../src/context/relational/extractor/slither-overlay.js';
import type { SandboxedProcessInvoker } from '../../src/static-analysis/slot-graph-loader.js';

const roots: string[] = [];

async function fixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'argus-relational-sandbox-'));
  roots.push(root);
  await mkdir(join(root, 'src'));
  await writeFile(join(root, 'foundry.toml'), '[profile.default]\nsrc = "src"\n');
  await writeFile(join(root, 'src/A.sol'), 'contract A { function f() external {} }\n');
  return root;
}

function result(status: 'ok' | 'failed', stdout: string, error?: string) {
  return {
    status,
    code: 0,
    signal: null,
    stdout,
    stderr: '',
    stdoutBytes: Buffer.byteLength(stdout),
    stderrBytes: 0,
    stdoutTruncated: false,
    stderrTruncated: false,
    durationMs: 1,
    ...(error ? { error } : {}),
  } as const;
}

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('relational analyzer sandbox boundary', () => {
  it('rejects a sandbox-repudiated semantic artifact with exit code zero', async () => {
    const repoRoot = await fixture();
    const artifact = JSON.stringify({
      schemaVersion: '1.0', extractor: 'slither-semantic', generatedAt: '2026-01-01T00:00:00Z',
      repoPath: repoRoot, scopeGlobs: [], slitherVersion: 'synthetic', contracts: [],
      stats: { contracts: 0, functions: 0, operations: 0, guards: 0, stateTransitions: 0, valueMovements: 0 },
      diagnostics: [],
    });
    const sandboxInvoker: SandboxedProcessInvoker = async ({ command }) => {
      if (command.includes('slither')) return result('ok', '0.11.5\n');
      if (command.includes('solc')) return result('ok', 'Version: 0.8.29\n');
      return result('failed', artifact, 'harness identity changed during execution');
    };
    const extracted = await extractRepoSemanticGraph({
      repoRoot,
      scopeFiles: ['src/A.sol'],
      pythonBin: '/pinned/python',
      skipApiProbe: true,
      sandboxInvoker,
    });
    expect(extracted.succeeded).toBe(false);
    expect(extracted.note).toContain('identity changed');
  });

  it('accepts only bounded schema-validated callgraph JSON from the sandbox', async () => {
    const repoRoot = await fixture();
    const sandboxInvoker: SandboxedProcessInvoker = async ({ args }) => {
      if (args.at(-1) === '--version') return result('ok', '0.11.5\n');
      return result('ok', JSON.stringify({
        schemaVersion: '1.0', truncated: false,
        edges: [{
          fromContract: 'A', fromFunction: 'f', fromSignature: 'f()',
          toContract: 'A', toFunction: 'g', toSignature: 'g()', callType: 'internal',
        }],
      }));
    };
    const extracted = await extractRepoCallGraph({
      repoRoot,
      slitherPath: '/pinned/slither',
      pythonBin: '/pinned/python',
      callgraphScriptPath: '/pinned/slither-callgraph.py',
      sandboxInvoker,
    });
    expect(extracted.succeeded).toBe(true);
    expect(extracted.edges).toHaveLength(1);
  });

  it('rejects a sandbox-repudiated callgraph result with exit code zero', async () => {
    const repoRoot = await fixture();
    const sandboxInvoker: SandboxedProcessInvoker = async ({ args }) => args.at(-1) === '--version'
      ? result('ok', '0.11.5\n')
      : result('failed', '', 'toolchain identity changed during execution');
    const extracted = await extractRepoCallGraph({
      repoRoot,
      slitherPath: '/pinned/slither',
      pythonBin: '/pinned/python',
      callgraphScriptPath: '/pinned/slither-callgraph.py',
      sandboxInvoker,
    });
    expect(extracted.succeeded).toBe(false);
    expect(extracted.note).toContain('identity changed');
  });

  it('rejects oversized optional signatures in callgraph JSON', async () => {
    const repoRoot = await fixture();
    const sandboxInvoker: SandboxedProcessInvoker = async ({ args }) => args.at(-1) === '--version'
      ? result('ok', '0.11.5\n')
      : result('ok', JSON.stringify({
        schemaVersion: '1.0', truncated: false,
        edges: [{
          fromContract: 'A', fromFunction: 'f', fromSignature: `f(${ 'x'.repeat(4_096) })`,
          toContract: 'A', toFunction: 'g', callType: 'internal',
        }],
      }));
    const extracted = await extractRepoCallGraph({
      repoRoot,
      pythonBin: '/pinned/python',
      callgraphScriptPath: '/pinned/slither-callgraph.py',
      sandboxInvoker,
    });
    expect(extracted.succeeded).toBe(false);
    expect(extracted.note).toContain('invalid edge');
  });
});
