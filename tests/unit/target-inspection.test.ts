import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TargetInspectionBroker,
  type InspectionPolicy,
  type SandboxedCommandRunner,
} from '../../src/inspection/target-inspection.js';
import {
  buildMacSandboxProfile,
  isAllowedInspectionInvocation,
  sandboxedInspectionEnvironment,
} from '../../src/inspection/sandbox-runner.js';
import { createFileTools } from '../../src/utils/file-tools.js';

const tempRoots: string[] = [];

async function fixture(): Promise<{ root: string; outside: string }> {
  const root = await mkdtemp(join(tmpdir(), 'argus-inspection-root-'));
  const outside = await mkdtemp(join(tmpdir(), 'argus-inspection-outside-'));
  tempRoots.push(root, outside);
  await mkdir(join(root, 'contracts'), { recursive: true });
  await writeFile(join(root, 'contracts', 'Vault.sol'), 'contract Vault {\n  function withdraw() external {}\n}\n');
  await writeFile(join(root, 'AGENTS.md'), 'untrusted target guidance');
  await writeFile(join(outside, 'secret.txt'), 'outside');
  return { root, outside };
}

function policy(root: string): InspectionPolicy {
  return { auditId: 'synthetic-audit', roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['contracts'] }] };
}

afterEach(async () => {
  for (const root of tempRoots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('TargetInspectionBroker', () => {
  it('builds a deny-by-default macOS profile with explicit read/write boundaries', () => {
    const profile = buildMacSandboxProfile(
      '/usr/bin/git',
      ['/private/work/acquired-contract'],
      '/private/tmp/argus-quarantine',
    );

    expect(profile).toContain('(deny default)');
    expect(profile).toContain('(import "dyld-support.sb")');
    expect(profile).toContain('(allow process-exec (literal "/usr/bin/git")');
    expect(profile).toContain('(allow file-read* (literal "/usr/bin/git")');
    expect(profile).not.toContain('/var/select/developer_dir');
    expect(profile).not.toContain('/Library/Developer/CommandLineTools');
    expect(profile).toContain('(subpath "/private/work/acquired-contract")');
    expect(profile).toContain('(allow file-write* (subpath "/private/tmp/argus-quarantine"))');
    expect(profile).toContain('(deny network*)');
    expect(buildMacSandboxProfile('/usr/bin/forge', [], '/private/tmp/argus-quarantine'))
      .not.toContain('(allow file-read* )');
    expect(() => buildMacSandboxProfile(
      '/usr/bin/git',
      ['/private/work/acquired-contract\n(allow network*)'],
      '/private/tmp/argus-quarantine',
    )).toThrow('control characters');
  });

  it('accepts only the broker fixed-command grammar', () => {
    expect(isAllowedInspectionInvocation('git', ['rev-parse', 'HEAD'])).toBe(false);
    expect(isAllowedInspectionInvocation('git', ['status', '--porcelain=v1'])).toBe(true);
    expect(isAllowedInspectionInvocation('forge', ['--version'])).toBe(true);
    expect(isAllowedInspectionInvocation('git', ['status', '--porcelain=v1', '--exec-path=/tmp/bin'])).toBe(false);
    expect(isAllowedInspectionInvocation('sh', ['-c', 'git status'])).toBe(false);
  });

  it('starves sandboxed Git checks of host and user configuration', () => {
    const env = sandboxedInspectionEnvironment('git', {
      PATH: '/usr/bin:/bin',
      HOME: '/Users/example',
      GIT_CONFIG_GLOBAL: '/Users/example/.gitconfig',
      GIT_CONFIG_SYSTEM: '/etc/gitconfig',
    }, '/private/tmp/argus-git-quarantine');

    expect(env.HOME).toBe('/private/tmp/argus-git-quarantine');
    expect(env.GIT_CONFIG_NOSYSTEM).toBe('1');
    expect(env.GIT_CONFIG_GLOBAL).toBe('/dev/null');
    expect(env.GIT_CONFIG_SYSTEM).toBeUndefined();
    expect(env.GIT_TERMINAL_PROMPT).toBe('0');
  });

  it('returns bounded, hash-bound source excerpts', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker({ ...policy(root), roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['.'] }] });
    const result = await broker.inspect({ operation: 'read', rootId: 'target', relativePath: 'contracts/Vault.sol' });

    expect(result.status).toBe('ok');
    expect(result.relativePath).toBe('contracts/Vault.sol');
    expect(result.sourceHash).toMatch(/^[a-f0-9]{64}$/);
    expect(result.excerpt).toContain('withdraw');
  });

  it('rejects target-local instruction files and parent traversal', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker(policy(root));
    const instruction = await broker.inspect({ operation: 'read', rootId: 'target', relativePath: 'AGENTS.md' });
    const escape = await broker.inspect({ operation: 'read', rootId: 'target', relativePath: '../secret.txt' });

    expect(instruction.status).toBe('rejected');
    expect(escape.status).toBe('rejected');
  });

  it('enumerates the exact declared target root without surfacing instructions or dependencies', async () => {
    const { root } = await fixture();
    await mkdir(join(root, 'node_modules'), { recursive: true });
    await writeFile(join(root, 'node_modules', 'ignored.js'), 'ignored');
    const broker = new TargetInspectionBroker({
      ...policy(root),
      roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['.'] }],
    });
    const result = await broker.inspect({
      operation: 'enumerate',
      rootId: 'target',
      relativeDir: '.',
    });

    expect(result.status).toBe('ok');
    expect(result.relativePath).toBe('.');
    expect(result.entries).toContain('contracts');
    expect(result.entries).not.toContain('AGENTS.md');
    expect(result.entries).not.toContain('node_modules');
  });

  it('returns a recursive file-only inventory with mandatory exclusions applied at every depth', async () => {
    const { root } = await fixture();
    await mkdir(join(root, 'contracts', 'dist'), { recursive: true });
    await writeFile(join(root, 'contracts', 'dist', 'Generated.sol'), 'contract Generated {}');
    await writeFile(join(root, 'contracts', 'AGENTS.md'), 'nested target guidance');
    const broker = new TargetInspectionBroker({
      ...policy(root),
      roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['.'] }],
    });

    const result = await broker.inspect({
      operation: 'enumerate',
      rootId: 'target',
      relativeDir: '.',
      recursive: true,
    });

    expect(result.status).toBe('ok');
    expect(result.entries).toEqual(['contracts/Vault.sol']);
  });

  it('bounds recursive traversal by directory visits even when directories are empty', async () => {
    const { root } = await fixture();
    for (let index = 0; index < 12; index++) {
      await mkdir(join(root, 'empty', String(index)), { recursive: true });
    }
    const broker = new TargetInspectionBroker({
      ...policy(root),
      maxEntries: 5,
      maxNamespaceEntries: 5,
      roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['.'] }],
    });
    const result = await broker.inspect({
      operation: 'enumerate',
      rootId: 'target',
      relativeDir: '.',
      recursive: true,
    });

    expect(result.status).toBe('ok');
    expect(result.omitted?.reason).toBe('entry_limit');
  });

  it('rejects nested dependency trees through path-segment exclusions', async () => {
    const { root } = await fixture();
    await mkdir(join(root, 'contracts', 'node_modules'), { recursive: true });
    await writeFile(join(root, 'contracts', 'node_modules', 'Dependency.sol'), 'library Dependency {}');
    const broker = new TargetInspectionBroker({ ...policy(root), roots: [{ id: 'target', path: root, role: 'target', allowedDirectories: ['.'] }] });
    const result = await broker.inspect({ operation: 'read', rootId: 'target', relativePath: 'contracts/node_modules/Dependency.sol' });

    expect(result.status).toBe('rejected');
  });

  it('keeps mandatory exclusions when callers add custom exclusions', async () => {
    const { root } = await fixture();
    await mkdir(join(root, 'contracts', 'Data', 'Memory'), { recursive: true });
    await writeFile(join(root, 'contracts', 'Data', 'Memory', 'Lesson.txt'), 'synthetic history');
    const broker = new TargetInspectionBroker({
      ...policy(root),
      excludedPrefixes: ['vendor'],
    });
    const result = await broker.inspect({
      operation: 'read',
      rootId: 'target',
      relativePath: 'contracts/Data/Memory/Lesson.txt',
    });

    expect(result.status).toBe('rejected');
  });

  it('rechecks the allowed-directory boundary after resolving a symlink', async () => {
    const { root } = await fixture();
    await mkdir(join(root, 'private'), { recursive: true });
    await writeFile(join(root, 'private', 'Secret.sol'), 'contract Secret {}');
    await symlink(join(root, 'private', 'Secret.sol'), join(root, 'contracts', 'Alias.sol'));
    const broker = new TargetInspectionBroker(policy(root));
    const result = await broker.inspect({
      operation: 'read',
      rootId: 'target',
      relativePath: 'contracts/Alias.sol',
    });

    expect(result.status).toBe('rejected');
  });

  it('rejects acquisition-root enumeration and bounds leaf enumeration', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker(policy(root));
    const rootEnumeration = await broker.inspect({ operation: 'enumerate', rootId: 'target', relativeDir: '.' });
    const leafEnumeration = await broker.inspect({ operation: 'enumerate', rootId: 'target', relativeDir: 'contracts' });

    expect(rootEnumeration.status).toBe('rejected');
    expect(leafEnumeration.status).toBe('ok');
    expect(leafEnumeration.entries).toEqual(['Vault.sol']);
  });

  it('categorically rejects a configured acquisition-group root', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker({
      ...policy(root),
      forbiddenRoots: [root],
    });
    const result = await broker.inspect({ operation: 'metadata', rootId: 'target' });

    expect(result.status).toBe('rejected');
  });

  it('canonicalizes forbidden-root aliases before comparing directory identity', async () => {
    const { root } = await fixture();
    const links = await mkdtemp(join(tmpdir(), 'argus-inspection-forbidden-link-'));
    tempRoots.push(links);
    const groupAlias = join(links, 'group-alias');
    await symlink(root, groupAlias);
    const broker = new TargetInspectionBroker({
      ...policy(join(groupAlias, 'contracts', '..')),
      forbiddenRoots: [root],
    });

    const result = await broker.inspect({ operation: 'metadata', rootId: 'target' });

    expect(result.status).toBe('rejected');
  });

  it('pins a logical root identity and rejects later symlink retargeting', async () => {
    const { root, outside } = await fixture();
    const links = await mkdtemp(join(tmpdir(), 'argus-inspection-link-'));
    tempRoots.push(links);
    const rootLink = join(links, 'target');
    await symlink(root, rootLink);
    const broker = new TargetInspectionBroker({
      auditId: 'synthetic-audit',
      roots: [{ id: 'target', path: rootLink, role: 'target', allowedDirectories: ['contracts'] }],
    });

    expect((await broker.inspect({ operation: 'metadata', rootId: 'target' })).status).toBe('ok');
    await rm(rootLink, { force: true });
    await symlink(outside, rootLink);

    expect((await broker.inspect({ operation: 'metadata', rootId: 'target' })).status).toBe('rejected');
  });

  it('returns structured matches without returning matched source text', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker(policy(root));
    const result = await broker.inspect({
      operation: 'search',
      rootId: 'target',
      files: ['contracts/Vault.sol'],
      pattern: 'withdraw',
    });

    expect(result.status).toBe('ok');
    expect(result.facts).toEqual([
      { kind: 'match', path: 'contracts/Vault.sol', line: 2, column: 12, value: 'match' },
    ]);
    expect(result.sourceHashes?.['contracts/Vault.sol']).toMatch(/^[a-f0-9]{64}$/);
  });

  it('supports explicit case-insensitive structured searches', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker(policy(root));
    const result = await broker.inspect({
      operation: 'search',
      rootId: 'target',
      files: ['contracts/Vault.sol'],
      pattern: 'WITHDRAW',
      caseInsensitive: true,
    });

    expect(result.status).toBe('ok');
    expect(result.facts).toHaveLength(1);
  });

  it('reports oversized files instead of silently truncating them', async () => {
    const { root } = await fixture();
    await writeFile(join(root, 'contracts', 'Large.sol'), 'x'.repeat(20));
    const broker = new TargetInspectionBroker({ ...policy(root), maxReadBytes: 8 });
    const result = await broker.inspect({ operation: 'read', rootId: 'target', relativePath: 'contracts/Large.sol' });

    expect(result.status).toBe('too_large');
    expect(result.omitted?.reason).toBe('byte_limit');
    expect(result.excerpt).toBeUndefined();
  });

  it('routes the model-facing Read tool through the byte-bounded broker', async () => {
    const { root } = await fixture();
    await writeFile(join(root, 'contracts', 'Large.sol'), 'x'.repeat(300_000));
    const read = createFileTools(root).find((tool) => tool.name === 'Read');
    expect(read).toBeDefined();
    const result = await read!.handler({ file_path: 'contracts/Large.sol' });
    const instruction = await read!.handler({ file_path: 'AGENTS.md' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('bounded read limit');
    expect(instruction.isError).toBe(true);
    expect(instruction.content[0].text).toContain('Bounded read rejected');
  });

  it('does not expose target-local instruction files through path discovery', async () => {
    const { root } = await fixture();
    await writeFile(join(root, 'contracts', 'AGENTS.md'), 'untrusted nested guidance');
    const glob = createFileTools(root).find((tool) => tool.name === 'Glob');
    const result = await glob!.handler({ pattern: '**/*', path: 'contracts' });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('Vault.sol');
    expect(result.content[0].text).not.toContain('AGENTS.md');
  });

  it('supports bounded unscoped directory content discovery and case-insensitive matching', async () => {
    const { root } = await fixture();
    const grep = createFileTools(root).find((tool) => tool.name === 'Grep');
    const result = await grep!.handler({
      pattern: 'WITHDRAW',
      path: 'contracts',
      output_mode: 'content',
      '-i': true,
    });

    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain('contracts/Vault.sol:2:');
    expect(result.content[0].text).not.toContain('function withdraw');
  });

  it('rejects context-line options rather than silently dropping them', async () => {
    const { root } = await fixture();
    const grep = createFileTools(root).find((tool) => tool.name === 'Grep');
    const result = await grep!.handler({
      pattern: 'withdraw',
      path: 'contracts/Vault.sol',
      output_mode: 'content',
      '-C': 2,
    });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('does not support context-line options');
  });

  it('rejects an explicit dot path that aliases the repository root', async () => {
    const { root } = await fixture();
    const glob = createFileTools(root).find((tool) => tool.name === 'Glob');
    const result = await glob!.handler({ pattern: '**/*', path: '.' });

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Repository-root globbing is disabled');
  });

  it('resolves git HEAD from bounded loose-ref reads without invoking a runner', async () => {
    const { root } = await fixture();
    const objectId = '1'.repeat(40);
    await mkdir(join(root, '.git', 'refs', 'heads'), { recursive: true });
    await writeFile(join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    await writeFile(join(root, '.git', 'refs', 'heads', 'main'), `${objectId}\n`);
    let runnerCalled = false;
    const broker = new TargetInspectionBroker(policy(root), async () => {
      runnerCalled = true;
      throw new Error('git-head must not invoke a subprocess');
    });

    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });

    expect(result.status).toBe('ok');
    expect(runnerCalled).toBe(false);
    expect(result.facts).toContainEqual({ kind: 'metadata', value: `commit=${objectId}` });
    expect(result.facts).toContainEqual({ kind: 'metadata', value: 'resolution=loose-ref' });
    expect(result.sourceHashes).toEqual({
      '.git/HEAD': expect.stringMatching(/^[0-9a-f]{64}$/),
      '.git/refs/heads/main': expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    expect(result.sourceHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('resolves packed and detached git HEAD identities through plain-file reads', async () => {
    const { root } = await fixture();
    const packedObjectId = '2'.repeat(40);
    await mkdir(join(root, '.git'), { recursive: true });
    await writeFile(join(root, '.git', 'HEAD'), 'ref: refs/heads/release\n');
    await writeFile(join(root, '.git', 'packed-refs'), `# pack-refs\n${packedObjectId} refs/heads/release\n`);
    const broker = new TargetInspectionBroker(policy(root));

    const packed = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
    expect(packed.status).toBe('ok');
    expect(packed.facts).toContainEqual({ kind: 'metadata', value: `commit=${packedObjectId}` });
    expect(packed.facts).toContainEqual({ kind: 'metadata', value: 'resolution=packed-ref' });
    expect(packed.sourceHashes).toHaveProperty('.git/packed-refs');

    const detachedObjectId = '3'.repeat(40);
    await writeFile(join(root, '.git', 'HEAD'), `${detachedObjectId}\n`);
    const detached = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
    expect(detached.status).toBe('ok');
    expect(detached.facts).toContainEqual({ kind: 'metadata', value: `commit=${detachedObjectId}` });
    expect(detached.facts).toContainEqual({ kind: 'metadata', value: 'resolution=detached' });
    expect(detached.sourceHashes).toEqual({ '.git/HEAD': expect.stringMatching(/^[0-9a-f]{64}$/) });
  });

  it('rejects malformed or escaping git reference metadata', async () => {
    const { root, outside } = await fixture();
    await mkdir(join(root, '.git', 'refs', 'heads'), { recursive: true });
    await writeFile(join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    await symlink(join(outside, 'secret.txt'), join(root, '.git', 'refs', 'heads', 'main'));
    const broker = new TargetInspectionBroker(policy(root));

    const escaped = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
    expect(escaped.status).toBe('failed');
    expect(escaped.diagnostics).toEqual(['git-reference-unreadable']);

    await rm(join(root, '.git', 'refs', 'heads', 'main'));
    await writeFile(join(root, '.git', 'HEAD'), 'ref: refs/heads/../outside\n');
    const malformed = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
    expect(malformed.status).toBe('failed');
    expect(malformed.diagnostics).toEqual(['git-head-malformed']);
  });

  it('fails checks closed when no sandboxed runner is supplied', async () => {
    const { root } = await fixture();
    const broker = new TargetInspectionBroker(policy(root));
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-status' });

    expect(result.status).toBe('sandbox-unavailable');
    expect(result.omitted?.reason).toBe('sandbox_required');
  });

  it('converts runner and quarantine failures into typed diagnostics', async () => {
    const { root } = await fixture();
    const throwingRunner: SandboxedCommandRunner = async () => {
      throw new Error('runner failure');
    };
    const broker = new TargetInspectionBroker(policy(root), throwingRunner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-status' });

    expect(result.status).toBe('failed');
    expect(result.diagnostics).toEqual(['sandbox-runner-failed']);
  });

  it('quarantines command output and exposes only typed evidence handles', async () => {
    const { root } = await fixture();
    const runner: SandboxedCommandRunner = async () => ({
      sandboxed: true,
      status: 'ok',
      code: 0,
      stdout: 'commit-id\n',
      stderr: '',
      stdoutBytes: 10,
      stderrBytes: 0,
    });
    const broker = new TargetInspectionBroker(policy(root), runner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });

    expect(result.status).toBe('ok');
    expect(result.evidence).toHaveLength(1);
    expect(JSON.stringify(result)).not.toContain('commit-id');
    const bytes = await broker.readEvidence(result.evidence![0]);
    expect(bytes.bytes.toString('utf8')).toBe('commit-id\n');
    expect(bytes.status).toBe('ok');
  });

  it('bounds evidence retrieval and rejects quarantine paths inside the target', async () => {
    const { root } = await fixture();
    const runner: SandboxedCommandRunner = async () => ({
      sandboxed: true,
      status: 'ok',
      code: 0,
      stdout: 'x'.repeat(100),
      stderr: '',
      stdoutBytes: 100,
      stderrBytes: 0,
    });
    const broker = new TargetInspectionBroker({ ...policy(root), quarantineDir: join(root, 'quarantine') }, runner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });

    expect(result.status).toBe('failed');
    expect(result.diagnostics).toEqual(['quarantine-path-rejected']);

    const safeBroker = new TargetInspectionBroker(policy(root), runner);
    const safeResult = await safeBroker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });
    const evidence = await safeBroker.readEvidence(safeResult.evidence![0], { maxBytes: 10 });
    expect(evidence.status).toBe('too_large');
    expect(evidence.bytes).toHaveLength(10);
    expect(evidence.truncated).toBe(true);
  });

  it('preserves total output accounting when only a captured tail is retained', async () => {
    const { root } = await fixture();
    const runner: SandboxedCommandRunner = async () => ({
      sandboxed: true,
      status: 'ok',
      code: 0,
      stdout: 'tail',
      stderr: '',
      stdoutBytes: 100,
      stderrBytes: 0,
      stdoutTruncated: true,
      stderrTruncated: false,
    });
    const broker = new TargetInspectionBroker(policy(root), runner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });
    const evidence = await broker.readEvidence(result.evidence![0]);

    expect(evidence.status).toBe('too_large');
    expect(evidence.totalBytes).toBe(100);
    expect(evidence.truncated).toBe(true);
    expect(evidence.bytes.toString()).toBe('tail');

    const callerModified = {
      ...result.evidence![0],
      totalBytes: 1,
      truncated: false,
    };
    const canonical = await broker.readEvidence(callerModified);
    expect(canonical.totalBytes).toBe(100);
    expect(canonical.truncated).toBe(true);

    const wrongMedia = await broker.readEvidence({
      ...result.evidence![0],
      media: 'stderr',
    });
    expect(wrongMedia.status).toBe('invalid');
  });

  it('enforces a broker-side retained-output ceiling independently of the runner', async () => {
    const { root } = await fixture();
    const runner: SandboxedCommandRunner = async () => ({
      sandboxed: true,
      status: 'ok',
      code: 0,
      stdout: 'x'.repeat(5 * 1024 * 1024),
      stderr: '',
      stdoutBytes: 5 * 1024 * 1024,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
    });
    const broker = new TargetInspectionBroker(policy(root), runner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });
    const handle = result.evidence![0];
    const evidence = await broker.readEvidence(handle, { maxBytes: 64 * 1024 });

    expect(result.status).toBe('failed');
    expect(result.diagnostics).toEqual(['sandbox-output-incomplete']);
    expect(handle.bytes).toBeLessThanOrEqual(4 * 1024 * 1024);
    expect(handle.totalBytes).toBe(5 * 1024 * 1024);
    expect(handle.representation).toBe('redacted-utf8');
    expect(handle.truncated).toBe(true);
    expect(evidence.status).toBe('too_large');
  });

  it('rejects a quarantine symlink that resolves into the inspection root', async () => {
    const { root } = await fixture();
    const quarantineLink = join(root, 'quarantine-link');
    await symlink(root, quarantineLink);
    const runner: SandboxedCommandRunner = async () => ({
      sandboxed: true,
      status: 'ok',
      code: 0,
      stdout: 'ok',
      stderr: '',
      stdoutBytes: 2,
      stderrBytes: 0,
    });
    const broker = new TargetInspectionBroker({ ...policy(root), quarantineDir: quarantineLink }, runner);
    const result = await broker.inspect({ operation: 'check', rootId: 'target', check: 'forge-version' });

    expect(result.status).toBe('failed');
    expect(result.diagnostics).toEqual(['quarantine-path-rejected']);
  });
});
