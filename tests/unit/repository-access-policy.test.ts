import { createHash } from 'crypto';
import { existsSync } from 'fs';
import { mkdir, mkdtemp, readFile, symlink, writeFile } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';
import { describe, expect, it } from 'vitest';
import {
  buildRepositoryAccessPolicy,
  bindRepositoryAccessPolicyCorpora,
  classifyPolicyPath,
  createScopedAccessMirror,
  createScopedExecutionWorkspace,
  extendRepositoryAccessPolicyEvidence,
  type RepositoryAccessPolicy,
} from '../../src/context/repository-access-policy.js';
import type { ResolvedScope } from '../../src/context/scope-resolver.js';
import { createScopedFileTools } from '../../src/utils/file-tools.js';
import type { ToolDefinition } from '../../src/providers/types.js';

// ─── Fixtures ────────────────────────────────────────────────────────────────

const FILES: Record<string, string> = {
  'src/Token.sol': 'contract Token { uint256 totalSupply; }\n',
  'src/Vault.sol': 'contract Vault { function withdraw() external {} }\n',
  'docs/spec.md': '# Spec\n\ntotalSupply must never decrease.\n',
  'secret/Owner.sol': 'contract Owner { address backdoor; }\n',
  'other/Helper.sol': 'library Helper { function totalSupply() external {} }\n',
};

async function makeRepo(): Promise<string> {
  const repo = await mkdtemp(join(tmpdir(), 'argus-policy-repo-'));
  for (const [rel, content] of Object.entries(FILES)) {
    const target = join(repo, ...rel.split('/'));
    await mkdir(join(target, '..'), { recursive: true });
    await writeFile(target, content, 'utf-8');
  }
  return repo;
}

function makeResolvedScope(overrides: Partial<ResolvedScope> = {}): ResolvedScope {
  return {
    primaryFiles: ['src/Token.sol', 'src/Vault.sol'],
    evidenceFiles: ['docs/spec.md'],
    excludedFiles: ['secret/Owner.sol'],
    declaration: {
      source: 'test scope',
      kind: 'caller-globs',
      platform: 'unknown',
      includes: ['src/**/*.sol', 'docs/spec.md'],
      excludes: ['secret/**'],
      authoritative: true,
    },
    diagnostics: [],
    ...overrides,
  };
}

function toolByName(tools: ToolDefinition[], name: string): ToolDefinition {
  const tool = tools.find((entry) => entry.name === name);
  if (!tool) throw new Error(`missing tool ${name}`);
  return tool;
}

function scopedTools(policy: RepositoryAccessPolicy) {
  const tools = createScopedFileTools(policy);
  return {
    read: toolByName(tools, 'Read'),
    grep: toolByName(tools, 'Grep'),
    glob: toolByName(tools, 'Glob'),
  };
}

// ─── Policy builder ──────────────────────────────────────────────────────────

describe('buildRepositoryAccessPolicy', () => {
  it('builds a scoped policy from a resolved scope, unioning caller exclusions', async () => {
    const repo = await makeRepo();
    const policy = buildRepositoryAccessPolicy(
      repo,
      makeResolvedScope(),
      new Set(['other/Helper.sol']),
    );

    expect(policy.scoped).toBe(true);
    expect(policy.root).toBe(repo);
    expect([...policy.primary].sort()).toEqual(['src/Token.sol', 'src/Vault.sol']);
    expect([...policy.evidence]).toEqual(['docs/spec.md']);
    expect(policy.excluded.has('secret/Owner.sol')).toBe(true);
    expect(policy.excluded.has('other/Helper.sol')).toBe(true);
    expect(classifyPolicyPath(policy, 'src/Token.sol')).toBe('primary');
    expect(classifyPolicyPath(policy, 'docs/spec.md')).toBe('evidence');
    expect(classifyPolicyPath(policy, 'secret/Owner.sol')).toBe('excluded');
    expect(classifyPolicyPath(policy, 'other/Helper.sol')).toBe('excluded');
    expect(classifyPolicyPath(policy, 'foundry.toml')).toBe('undeclared');
  });

  it('lets caller exclusions win over primary membership', async () => {
    const repo = await makeRepo();
    const policy = buildRepositoryAccessPolicy(
      repo,
      makeResolvedScope(),
      new Set(['src/Vault.sol']),
    );

    expect(policy.primary.has('src/Vault.sol')).toBe(false);
    expect(classifyPolicyPath(policy, 'src/Vault.sol')).toBe('excluded');
  });

  it('builds an unscoped whole-repo policy when no scope was declared', async () => {
    const repo = await makeRepo();
    const policy = buildRepositoryAccessPolicy(repo, null, new Set(['secret/Owner.sol']));

    expect(policy.scoped).toBe(false);
    expect(policy.primary.size).toBe(0);
    expect(policy.evidence.size).toBe(0);
    expect(policy.excluded.has('secret/Owner.sol')).toBe(true);
    // Undeclared paths are allowed in whole-repo mode; only excluded is denied.
    expect(classifyPolicyPath(policy, 'other/Helper.sol')).toBe('undeclared');
  });

  it('binds whole-repo loaded corpora without making the policy scoped', async () => {
    const repo = await makeRepo();
    const policy = bindRepositoryAccessPolicyCorpora(
      buildRepositoryAccessPolicy(repo, null, new Set(['secret/Owner.sol'])),
      ['src/Token.sol', 'docs/spec.md', 'secret/Owner.sol', 'manual-run/output.sol'],
      ['docs/spec.md'],
    );

    expect(policy.scoped).toBe(false);
    expect(classifyPolicyPath(policy, 'src/Token.sol')).toBe('primary');
    expect(classifyPolicyPath(policy, 'docs/spec.md')).toBe('evidence');
    expect(classifyPolicyPath(policy, 'secret/Owner.sol')).toBe('excluded');
    expect(classifyPolicyPath(policy, 'manual-run/output.sol')).toBe('excluded');
  });

  it('authorizes derived dependencies as evidence without widening other scoped paths', async () => {
    const repo = await makeRepo();
    const policy = extendRepositoryAccessPolicyEvidence(
      buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()),
      ['other/Helper.sol', 'secret/Owner.sol', 'reports/stale.sol'],
    );

    expect(policy.scoped).toBe(true);
    expect(classifyPolicyPath(policy, 'other/Helper.sol')).toBe('evidence');
    expect(classifyPolicyPath(policy, 'secret/Owner.sol')).toBe('excluded');
    expect(classifyPolicyPath(policy, 'reports/stale.sol')).toBe('excluded');
    expect(classifyPolicyPath(policy, 'package.json')).toBe('undeclared');
  });
});

// ─── Scoped Read ─────────────────────────────────────────────────────────────

describe('scoped Read tool', () => {
  it('reads primary files tagged primary-analysis with a sha256', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: 'src/Token.sol' });

    expect(result.isError).not.toBe(true);
    const text = result.content[0].text;
    expect(text).toContain('Path: src/Token.sol');
    expect(text).toContain('Purpose: primary-analysis');
    const sha256 = createHash('sha256').update(FILES['src/Token.sol']).digest('hex');
    expect(text).toContain(`SHA256: ${sha256}`);
    expect(text).toContain('contract Token');
  });

  it('reads evidence files tagged supporting-evidence', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: 'docs/spec.md' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('Purpose: supporting-evidence');
    expect(result.content[0].text).toContain('SHA256: ');
    expect(result.content[0].text).toContain('totalSupply must never decrease');
  });

  it('denies excluded paths', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: 'secret/Owner.sol' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('excluded from the audit scope');
    expect(result.content[0].text).not.toContain('backdoor');
  });

  it('denies undeclared paths when a scope is declared', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: 'other/Helper.sol' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('not declared in the audit scope');
    expect(result.content[0].text).not.toContain('library Helper');
  });

  it('allows undeclared paths in whole-repo mode but still denies excluded ones', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(
      buildRepositoryAccessPolicy(repo, null, new Set(['secret/Owner.sol'])),
    );

    const undeclared = await read.handler({ file_path: 'other/Helper.sol' });
    expect(undeclared.isError).not.toBe(true);
    expect(undeclared.content[0].text).toContain('library Helper');

    const excluded = await read.handler({ file_path: 'secret/Owner.sol' });
    expect(excluded.isError).toBe(true);
    expect(excluded.content[0].text).toContain('excluded from the audit scope');
  });
});

// ─── Containment still holds through the scoped tools ────────────────────────

describe('scoped tool containment', () => {
  it('rejects absolute paths outside the repository', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: '/etc/passwd' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('escapes audited repository');
  });

  it('rejects parent-directory traversal', async () => {
    const repo = await makeRepo();
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: '../outside.txt' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('escapes audited repository');
  });

  it('rejects symlink escapes', async () => {
    const repo = await makeRepo();
    const outside = await mkdtemp(join(tmpdir(), 'argus-policy-outside-'));
    await writeFile(join(outside, 'outside.sol'), 'contract Outside {}\n', 'utf-8');
    await symlink(join(outside, 'outside.sol'), join(repo, 'escape.sol'));
    const { read } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await read.handler({ file_path: 'escape.sol' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('escapes audited repository');
  });
});

// ─── Scoped Grep / Glob ──────────────────────────────────────────────────────

describe('scoped Grep tool', () => {
  it('files_with_matches only surfaces declared files', async () => {
    const repo = await makeRepo();
    const { grep } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await grep.handler({ pattern: 'totalSupply', output_mode: 'files_with_matches' });

    expect(result.isError).not.toBe(true);
    const text = result.content[0].text;
    expect(text).toContain('src/Token.sol');
    expect(text).toContain('docs/spec.md');
    expect(text).not.toContain('other/Helper.sol');
    expect(text).not.toContain('secret/Owner.sol');
  });

  it('content mode drops lines from excluded/undeclared files', async () => {
    const repo = await makeRepo();
    const { grep } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await grep.handler({ pattern: 'totalSupply|backdoor', output_mode: 'content' });

    expect(result.isError).not.toBe(true);
    const text = result.content[0].text;
    expect(text).toContain('src/Token.sol');
    expect(text).not.toContain('other/Helper.sol');
    expect(text).not.toContain('secret/Owner.sol');
    expect(text).not.toContain('backdoor');
  });

  it('denies a grep targeted directly at an excluded file', async () => {
    const repo = await makeRepo();
    const { grep } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await grep.handler({ pattern: 'backdoor', path: 'secret/Owner.sol', output_mode: 'content' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('excluded from the audit scope');
  });
});

describe('scoped Glob tool', () => {
  it('only surfaces declared files', async () => {
    const repo = await makeRepo();
    const { glob } = scopedTools(buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set()));

    const result = await glob.handler({ pattern: '**/*.sol' });

    expect(result.isError).not.toBe(true);
    const text = result.content[0].text;
    expect(text).toContain('src/Token.sol');
    expect(text).toContain('src/Vault.sol');
    expect(text).not.toContain('other/Helper.sol');
    expect(text).not.toContain('secret/Owner.sol');
  });
});

// ─── Codex staged mirror ─────────────────────────────────────────────────────

describe('createScopedAccessMirror', () => {
  it('stages only primary + evidence files, preserving relative layout', async () => {
    const repo = await makeRepo();
    const policy = buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set());

    const mirror = await createScopedAccessMirror(policy);
    try {
      expect(mirror.files.sort()).toEqual(['docs/spec.md', 'src/Token.sol', 'src/Vault.sol']);
      for (const rel of mirror.files) {
        const staged = join(mirror.root, ...rel.split('/'));
        expect(existsSync(staged)).toBe(true);
        expect(await readFile(staged, 'utf-8')).toBe(FILES[rel]);
      }
      // Excluded and undeclared files are absent from the mirror.
      expect(existsSync(join(mirror.root, 'secret/Owner.sol'))).toBe(false);
      expect(existsSync(join(mirror.root, 'other/Helper.sol'))).toBe(false);
    } finally {
      await mirror.cleanup();
    }
    expect(existsSync(mirror.root)).toBe(false);
  });
});

describe('createScopedExecutionWorkspace', () => {
  it('adds only fixed root build descriptors and never undeclared source', async () => {
    const repo = await makeRepo();
    await writeFile(join(repo, 'foundry.toml'), '[profile.default]\nsrc = "src"\n', 'utf-8');
    const policy = buildRepositoryAccessPolicy(repo, makeResolvedScope(), new Set());

    const workspace = await createScopedExecutionWorkspace(policy);
    try {
      expect(workspace.files).toContain('foundry.toml');
      expect(workspace.files).toContain('src/Token.sol');
      expect(workspace.files).not.toContain('other/Helper.sol');
      expect(existsSync(join(workspace.root, 'other/Helper.sol'))).toBe(false);
    } finally {
      await workspace.cleanup();
    }
  });
});
