/**
 * Fix 8 tests: scoped Grep/Glob constrain TRAVERSAL, not just results.
 *
 * Pre-fix, the scoped file tools ran ripgrep from the repo root and filtered
 * denied lines afterwards — excluded files were still OPENED (grep) and
 * ENUMERATED (glob). Post-fix:
 *
 *   - scoped Grep passes the policy's allowed files as EXPLICIT ripgrep
 *     targets (rg never walks the tree), and applies the user's glob/type
 *     filters in-process (rg ignores them for explicit targets);
 *   - scoped Glob matches the pattern in-process against the allowed set —
 *     ripgrep is never spawned at all;
 *   - whole-repo policies prune `excluded` paths up front via `!` ignore
 *     globs so rg never opens them either.
 *
 * The "never opened" guarantee is pinned two ways: by recording every
 * ripGrep invocation (targets + args), and with a FIFO at an excluded path
 * (any open() of a FIFO with no writer blocks until the 30s abort fires, so
 * a regression surfaces as a tool error instead of a clean result).
 */

import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const ripGrepCalls: Array<{ args: string[]; target: string | string[] }> = [];

vi.mock('../../src/utils/ripgrep.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../src/utils/ripgrep.js')>();
  return {
    ...original,
    ripGrep: (args: string[], target: string | string[], signal: AbortSignal) => {
      ripGrepCalls.push({ args, target });
      return original.ripGrep(args, target, signal);
    },
  };
});

import {
  buildRepositoryAccessPolicy,
  type RepositoryAccessPolicy,
} from '../../src/context/repository-access-policy.js';
import type { ResolvedScope } from '../../src/context/scope-resolver.js';
import { createScopedFileTools } from '../../src/utils/file-tools.js';
import type { ToolDefinition } from '../../src/providers/types.js';

const execFileAsync = promisify(execFile);

let repo: string | undefined;

beforeEach(() => {
  ripGrepCalls.length = 0;
});

afterEach(async () => {
  if (repo) await rm(repo, { recursive: true, force: true });
  repo = undefined;
});

async function write(path: string, content: string): Promise<void> {
  await mkdir(join(path, '..'), { recursive: true });
  await writeFile(path, content, 'utf-8');
}

function toolByName(tools: ToolDefinition[], name: string): ToolDefinition {
  const tool = tools.find((entry) => entry.name === name);
  if (!tool) throw new Error(`missing tool ${name}`);
  return tool;
}

function scopedScope(overrides: Partial<ResolvedScope> = {}): ResolvedScope {
  return {
    primaryFiles: ['src/A.sol'],
    evidenceFiles: ['docs/spec.md'],
    excludedFiles: ['secret/Owner.sol'],
    declaration: {
      source: 'test-scope',
      kind: 'caller-globs',
      platform: 'unknown',
      includes: ['src/A.sol', 'docs/spec.md'],
      excludes: ['secret/Owner.sol'],
      authoritative: true,
    },
    diagnostics: [],
    ...overrides,
  };
}

async function makeRepo(withFifo = false): Promise<string> {
  repo = await mkdtemp(join(tmpdir(), 'argus-scoped-tools-'));
  await write(join(repo, 'src', 'A.sol'), 'contract A { uint vault; }\n');
  await write(join(repo, 'docs', 'spec.md'), '# spec\nvault invariant\n');
  if (withFifo) {
    // A FIFO at the excluded path: any open() blocks forever (no writer),
    // so a traversal that touches it hangs until the abort timeout and
    // surfaces as a tool error — a clean fast result proves it was pruned.
    await mkdir(join(repo, 'secret'), { recursive: true });
    await execFileAsync('mkfifo', [join(repo, 'secret', 'Owner.sol')]);
  } else {
    await write(join(repo, 'secret', 'Owner.sol'), 'contract Owner { uint vault; }\n');
  }
  return repo;
}

function scopedPolicy(root: string, overrides: Partial<ResolvedScope> = {}): RepositoryAccessPolicy {
  return buildRepositoryAccessPolicy(root, scopedScope(overrides), new Set());
}

describe('scoped Grep: traversal constrained to the allowed file set', () => {
  it('searches only allowed files as explicit targets — the excluded file is never opened', async () => {
    const root = await makeRepo();
    const grep = toolByName(createScopedFileTools(scopedPolicy(root)), 'Grep');

    const result = await grep.handler({ pattern: 'vault' });

    expect(result.isError).not.toBe(true);
    const text = result.content[0].text;
    expect(text).toContain('src/A.sol');
    expect(text).toContain('docs/spec.md');
    expect(text).not.toContain('secret/Owner.sol');

    // Traversal proof: rg received ONLY explicit allowed file targets —
    // never the repo root / a directory — so it could not open the
    // excluded file even transiently.
    expect(ripGrepCalls.length).toBeGreaterThan(0);
    for (const call of ripGrepCalls) {
      expect(Array.isArray(call.target)).toBe(true);
      for (const target of call.target as string[]) {
        expect(target).not.toBe(root);
        expect(target).not.toContain('secret');
        expect(['/src/A.sol', '/docs/spec.md'].some((suffix) => target.endsWith(suffix))).toBe(true);
      }
    }
  });

  it('an excluded FIFO is never opened (would block until the abort timeout)', async () => {
    const root = await makeRepo(true);
    const grep = toolByName(createScopedFileTools(scopedPolicy(root)), 'Grep');

    const started = Date.now();
    const result = await grep.handler({ pattern: 'vault' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('src/A.sol');
    // Far below the 30s abort horizon — nothing blocked on the FIFO.
    expect(Date.now() - started).toBeLessThan(20_000);
  });

  it('a search path containing no allowed files returns empty WITHOUT spawning rg', async () => {
    const root = await makeRepo();
    const grep = toolByName(createScopedFileTools(scopedPolicy(root)), 'Grep');

    const result = await grep.handler({ pattern: 'vault', path: 'secret' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('No files found');
    expect(ripGrepCalls.length).toBe(0);
  });

  it('the user glob filter is applied to the candidate set in-process', async () => {
    const root = await makeRepo();
    const grep = toolByName(createScopedFileTools(scopedPolicy(root)), 'Grep');

    const result = await grep.handler({ pattern: 'vault', glob: '*.rs' });

    expect(result.content[0].text).toContain('No files found');
    expect(ripGrepCalls.length).toBe(0);
  });

  it('an unknown --type is an error and never spawns a search', async () => {
    const root = await makeRepo();
    const grep = toolByName(createScopedFileTools(scopedPolicy(root)), 'Grep');

    const result = await grep.handler({ pattern: 'vault', type: 'not-a-real-type' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('unrecognized file type');
    expect(ripGrepCalls.length).toBe(0);
  });
});

describe('scoped Glob: in-process matching, no tree enumeration', () => {
  it('never spawns ripgrep and returns only allowed matches', async () => {
    const root = await makeRepo();
    const globTool = toolByName(createScopedFileTools(scopedPolicy(root)), 'Glob');

    const result = await globTool.handler({ pattern: '**/*.sol' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('src/A.sol');
    expect(result.content[0].text).not.toContain('secret/Owner.sol');
    expect(ripGrepCalls.length).toBe(0);
  });

  it('globbing an excluded subtree returns nothing without touching rg', async () => {
    const root = await makeRepo();
    const globTool = toolByName(createScopedFileTools(scopedPolicy(root)), 'Glob');

    const result = await globTool.handler({ pattern: '**/*.sol', path: 'secret' });

    expect(result.content[0].text).toContain('No files found');
    expect(ripGrepCalls.length).toBe(0);
  });
});

describe('whole-repo policy: excluded paths pruned via ignore globs', () => {
  it('grep prunes excluded files up front (never opened by rg)', async () => {
    const root = await makeRepo();
    const policy = buildRepositoryAccessPolicy(root, null, new Set(['secret/Owner.sol']));
    const grep = toolByName(createScopedFileTools(policy), 'Grep');

    const result = await grep.handler({ pattern: 'vault' });

    expect(result.content[0].text).toContain('src/A.sol');
    expect(result.content[0].text).not.toContain('secret/Owner.sol');
    // Whole-repo mode still searches from the root (a single string target),
    // but the exclusion is pushed into rg as an ignore glob so the file is
    // never opened. (The target is the realpath'd root — /tmp is a symlink
    // on macOS — so assert on shape, not equality.)
    const searchCalls = ripGrepCalls.filter((c) => typeof c.target === 'string');
    expect(searchCalls.length).toBeGreaterThan(0);
    for (const call of searchCalls) {
      expect(call.args).toContain('!secret/Owner.sol');
    }
  });

  it('glob prunes excluded files up front (never enumerated by rg)', async () => {
    const root = await makeRepo();
    const policy = buildRepositoryAccessPolicy(root, null, new Set(['secret/Owner.sol']));
    const globTool = toolByName(createScopedFileTools(policy), 'Glob');

    const result = await globTool.handler({ pattern: '**/*.sol' });

    expect(result.content[0].text).toContain('src/A.sol');
    expect(result.content[0].text).not.toContain('secret/Owner.sol');
    const searchCalls = ripGrepCalls.filter((c) => typeof c.target === 'string');
    expect(searchCalls.length).toBeGreaterThan(0);
    for (const call of searchCalls) {
      expect(call.args).toContain('!secret/Owner.sol');
    }
  });
});
