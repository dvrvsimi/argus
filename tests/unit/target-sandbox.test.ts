import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { createServer } from 'node:net';
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveExecutable } from '../../src/utils/subprocess.js';
import { verifyInvariantProbeExecution, type ExecutionProbeResult } from '../../src/verify/execution.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';

import {
  buildMacTargetSandboxProfile,
  createMacTargetSandboxBackend,
  materializeFoundryWritableDirectories,
  probeMacTargetSandboxAvailability,
  targetSandboxInvocationAllowed,
  type TargetIdentityBinding,
  type TargetSandboxResult,
} from '../../src/inspection/target-sandbox.js';

const roots: string[] = [];
const nativeSandboxAvailable = await probeMacTargetSandboxAvailability();
const forgePath = resolveExecutable('forge', process.env.PATH);
const solcPath = resolveExecutable(
  'solc-0.8.34',
  '/Users/dvrvsimi/.solc-select/artifacts/solc-0.8.34',
);
const clangPath = resolveExecutable('clang', '/usr/bin');
const nativeFoundryAvailable = nativeSandboxAvailable && Boolean(forgePath && solcPath);
const nativeProbeAvailable = nativeSandboxAvailable && Boolean(clangPath);
const execFileAsync = promisify(execFile);

function expectStatus(result: TargetSandboxResult, expected: TargetSandboxResult['status']): void {
  if (result.status !== expected) {
    const syntheticDebug = process.env.ARGUS_NATIVE_SANDBOX_DEBUG === '1'
      ? ` stdout=${JSON.stringify(result.stdout)} stderr=${JSON.stringify(result.stderr)}`
      : '';
    throw new Error(`sandbox status mismatch: expected=${expected} actual=${result.status} category=${result.diagnostic} code=${String(result.code)} signal=${String(result.signal)} stdout-bytes=${result.stdoutBytes} stderr-bytes=${result.stderrBytes}${syntheticDebug}`);
  }
}

async function fixture() {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-target-sandbox-')));
  roots.push(root);
  const targetRoot = join(root, 'target');
  const harnessRoot = join(root, 'harness');
  const buildRoot = join(root, 'build');
  const scratchRoot = join(root, 'scratch');
  const evidenceRoot = join(root, 'evidence');
  const outsideRoot = join(root, 'outside');
  await Promise.all([targetRoot, harnessRoot, buildRoot, scratchRoot, evidenceRoot, outsideRoot].map((path) => mkdir(path, { mode: 0o700 })));
  await writeFile(join(targetRoot, 'input.txt'), 'sealed-source', 'utf8');
  await writeFile(join(harnessRoot, 'source.txt'), 'staged-source', 'utf8');
  const verifySha256 = async () => hashSyntheticTree(targetRoot);
  const expectedSha256 = await verifySha256();
  const verifyHarnessSha256 = async () => hashSyntheticTree(harnessRoot);
  const expectedHarnessSha256 = await verifyHarnessSha256();
  return {
    targetRoot, harnessRoot, buildRoot, scratchRoot, evidenceRoot, outsideRoot,
    identity: { expectedSha256, verifySha256 } satisfies TargetIdentityBinding,
    harnessIdentity: { expectedSha256: expectedHarnessSha256, verifySha256: verifyHarnessSha256 } satisfies TargetIdentityBinding,
  };
}

async function hashSyntheticTree(root: string): Promise<string> {
  const hash = createHash('sha256');
  const visit = async (directory: string, prefix = ''): Promise<void> => {
    const entries = (await readdir(directory, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const path = join(directory, entry.name);
      if (entry.isDirectory()) await visit(path, relative);
      else if (entry.isFile()) {
        hash.update(relative).update('\0').update(await readFile(path)).update('\0');
      }
    }
  };
  await visit(root);
  return hash.digest('hex');
}

afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('TargetSandboxBackend', () => {
  it('binds exact dependency metadata denials into the sandbox profile', () => {
    const input = {
      executable: '/bin/cp', executableFiles: ['/bin/cp'], targetRoot: '/sealed/target',
      harnessRoot: '/sealed/harness', buildRoot: '/sealed/build', scratchRoot: '/sealed/scratch',
      profilePath: '/sealed/evidence/profile.sb', runtimeReads: [],
    };
    const baseline = buildMacTargetSandboxProfile(input);
    const denied = buildMacTargetSandboxProfile({ ...input, deniedTargetMetadataPaths: ['lib/example/.git'] });
    expect(denied).toContain('(subpath "/sealed/target/lib/example/.git")');
    expect(denied).not.toBe(baseline);
    for (const path of ['../outside/.git', 'lib/example', 'lib/../.git', '/outside/.git']) {
      expect(() => buildMacTargetSandboxProfile({ ...input, deniedTargetMetadataPaths: [path] }))
        .toThrow('invalid denied metadata namespace');
    }
  });

  it.runIf(process.platform === 'darwin').each(['root', 'dependency', 'harness-alias', 'metadata-alias'] as const)(
    'rejects %s metadata seeding before subprocess execution', async (kind) => {
      const f = await fixture();
      await mkdir(join(f.targetRoot, '.git'));
      await mkdir(join(f.targetRoot, 'lib/example/.git'), { recursive: true });
      await writeFile(join(f.targetRoot, '.git/HEAD'), 'synthetic root metadata');
      await writeFile(join(f.targetRoot, 'lib/example/.git/HEAD'), 'synthetic dependency metadata');
      let source = join(f.targetRoot, kind === 'root' ? '.git/HEAD' : 'lib/example/.git/HEAD');
      if (kind === 'harness-alias') {
        source = join(f.harnessRoot, 'metadata-link');
        await symlink(join(f.targetRoot, 'lib/example/.git/HEAD'), source);
      } else if (kind === 'metadata-alias') {
        source = join(f.targetRoot, 'lib/example/.git/source-link');
        await symlink(join(f.targetRoot, 'input.txt'), source);
      }
      const targetIdentity = { ...f.identity, expectedSha256: await f.identity.verifySha256(),
        deniedMetadataPaths: ['lib/example/.git'] };
      const harnessIdentity = { ...f.harnessIdentity, expectedSha256: await f.harnessIdentity.verifySha256() };
      const backend = await createMacTargetSandboxBackend({
        allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true, skipAvailabilityProbe: true,
      });
      expect(backend).toBeDefined();
      const result = await backend!.run({
        runner: 'synthetic', command: '/bin/cp', args: [],
        targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
        evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity, harnessIdentity,
        seedFiles: [{ source, relativeDestination: 'seed.txt' }],
      });
      expect(result.diagnostic).toBe('argument-policy');
      expect(result.error).toContain('denied metadata namespace');
      expect(await readdir(f.scratchRoot)).toEqual([]);
    },
  );

  it.runIf(nativeSandboxAvailable).each(['direct', 'harness-alias'] as const)(
    'denies %s executable reads of declared dependency metadata', async (mode) => {
      const f = await fixture();
      await mkdir(join(f.targetRoot, 'lib/example/.git'), { recursive: true });
      await writeFile(join(f.targetRoot, 'lib/example/.git/HEAD'), 'synthetic metadata');
      let source = join(f.targetRoot, 'lib/example/.git/HEAD');
      if (mode === 'harness-alias') {
        const alias = join(f.harnessRoot, 'dependency-metadata');
        await symlink(join(f.targetRoot, 'lib/example/.git'), alias);
        source = join(alias, 'HEAD');
      }
      const targetIdentity = { ...f.identity, expectedSha256: await f.identity.verifySha256(),
        deniedMetadataPaths: ['lib/example/.git'] };
      const harnessIdentity = { ...f.harnessIdentity, expectedSha256: await f.harnessIdentity.verifySha256() };
      const backend = await createMacTargetSandboxBackend({ allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true });
      const result = await backend!.run({
        runner: 'synthetic', command: '/bin/cp', args: [source, join(f.buildRoot, 'metadata.txt')],
        targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
        evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity, harnessIdentity, timeoutMs: 3000,
      });
      expect(result.status).toBe('failed');
      expect(result.diagnostic).toBe('sandbox-process-failed');
      await expect(readFile(join(f.buildRoot, 'metadata.txt'))).rejects.toThrow();
    },
  );

  it('admits only the bounded Slither and pinned Python grammars', () => {
    const script = '/argus/scripts/slither-semantic.py';
    const scripts = new Set([script]);
    expect(targetSandboxInvocationAllowed('slither', '/tool/slither', ['--version'], false, scripts)).toBe(true);
    expect(targetSandboxInvocationAllowed('slither', '/tool/slither', ['/target', '--print', 'call-graph', '--disable-color'], false, scripts)).toBe(true);
    expect(targetSandboxInvocationAllowed('slither', '/tool/slither', ['/target', '--json', '-'], false, scripts)).toBe(false);
    expect(targetSandboxInvocationAllowed('slither', '/tool/python3', [script, '/target'], false, scripts)).toBe(true);
    expect(targetSandboxInvocationAllowed('slither', '/tool/python3', ['-m', 'slither', '--version'], false, scripts)).toBe(true);
    expect(targetSandboxInvocationAllowed('slither', '/tool/python3', ['-m', 'slither', '/target', '--print', 'call-graph', '--disable-color'], false, scripts)).toBe(true);
    expect(targetSandboxInvocationAllowed('slither', '/tool/python3', ['/target/untrusted.py'], false, scripts)).toBe(false);
  });

  it('generates a policy with immutable target/evidence roots, separate writes, and denied network', () => {
    const profile = buildMacTargetSandboxProfile({
      executable: '/bin/cp', executableFiles: ['/bin/cp'], targetRoot: '/sealed/target',
      harnessRoot: '/sealed/harness', buildRoot: '/sealed/build', scratchRoot: '/sealed/scratch',
      profilePath: '/sealed/evidence/profile.sb', runtimeReads: [],
    });
    expect(profile).toContain('(deny default)');
    expect(profile).toContain('(deny network*)');
    expect(profile).toContain('(deny file-read* (subpath "/sealed/target/.git") (subpath "/sealed/harness/.git"))');
    expect(profile).toContain('(allow file-write* (subpath "/sealed/build") (subpath "/sealed/scratch"))');
    expect(profile).not.toContain('(allow file-write* (subpath "/sealed/harness")');
    expect(profile).not.toContain('(allow file-write* (subpath "/sealed/evidence")');
    expect(profile).not.toContain('(allow file-write* (subpath "/sealed/target")');
    expect(profile).not.toContain('(subpath "/sealed/evidence")');
    expect(profile).toContain('(literal "/sealed/evidence/profile.sb")');
  });

  it('materializes only Foundry directories contained by the fresh build root', async () => {
    const f = await fixture();
    const outside = join(f.outsideRoot, 'forbidden-build-info');
    const created = await materializeFoundryWritableDirectories({
      FOUNDRY_OUT: join(f.buildRoot, 'out'),
      FOUNDRY_CACHE_PATH: join(f.buildRoot, 'cache'),
      FOUNDRY_BUILD_INFO_PATH: join(f.buildRoot, 'out', 'build-info'),
    }, f.buildRoot);
    const rejected = await materializeFoundryWritableDirectories({ FOUNDRY_OUT: outside }, f.buildRoot);

    expect(created).toEqual([
      join(f.buildRoot, 'out'),
      join(f.buildRoot, 'cache'),
      join(f.buildRoot, 'out', 'build-info'),
    ]);
    expect(await readdir(join(f.buildRoot, 'out', 'build-info'))).toEqual([]);
    expect(await readdir(join(f.buildRoot, 'cache'))).toEqual([]);
    expect(rejected).toEqual([]);
    expect(await readdir(f.outsideRoot)).not.toContain('forbidden-build-info');
  });

  it.runIf(nativeSandboxAvailable)('materializes validated Foundry directories only after writable-root freshness admission', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/usr/bin/true'] },
      allowSynthetic: true,
    });
    const result = await backend!.run({
      runner: 'synthetic', command: '/usr/bin/true', args: [],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot,
      scratchRoot: f.scratchRoot, evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot,
      targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
      env: {
        FOUNDRY_OUT: join(f.buildRoot, 'out'),
        FOUNDRY_CACHE_PATH: join(f.buildRoot, 'cache'),
        FOUNDRY_BUILD_INFO_PATH: join(f.buildRoot, 'out', 'build-info'),
      },
    });

    expectStatus(result, 'ok');
    expect(await readdir(join(f.buildRoot, 'out', 'build-info'))).toEqual([]);
    expect(await readdir(join(f.buildRoot, 'cache'))).toEqual([]);
  });

  it('admits generated executables only for an explicitly cargo-capable profile', () => {
    const common = {
      executable: '/toolchain/bin/cargo',
      executableFiles: ['/toolchain/bin/cargo', '/toolchain/bin/rustc'],
      targetRoot: '/sealed/target',
      harnessRoot: '/sealed/harness',
      buildRoot: '/sealed/build',
      scratchRoot: '/sealed/scratch',
      profilePath: '/sealed/evidence/profile.sb',
      runtimeReads: [],
    };
    const cargoProfile = buildMacTargetSandboxProfile({ ...common, allowBuildExecutables: true });
    const defaultProfile = buildMacTargetSandboxProfile(common);
    expect(cargoProfile).toContain(
      '(allow process-exec (literal "/toolchain/bin/cargo") (literal "/toolchain/bin/rustc") (subpath "/sealed/build"))',
    );
    expect(cargoProfile).toContain(
      '(allow file-map-executable (literal "/toolchain/bin/cargo") (literal "/toolchain/bin/rustc") (subpath "/sealed/build")',
    );
    const defaultProcessExec = defaultProfile.split('\n').find((line) => line.startsWith('(allow process-exec'));
    const defaultExecutableMap = defaultProfile.split('\n').find((line) => line.startsWith('(allow file-map-executable'));
    expect(defaultProcessExec).not.toContain('(subpath "/sealed/build")');
    expect(defaultExecutableMap).not.toContain('(subpath "/sealed/build")');
  });

  it.runIf(nativeSandboxAvailable)('allows exact target reads into the harness and retains broker-only evidence', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true,
    });
    expect(backend).toBeDefined();
    const result = await backend!.run({
      runner: 'synthetic', command: '/bin/cp',
      args: [join(f.targetRoot, 'input.txt'), join(f.buildRoot, 'copied.txt')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
      timeoutMs: 3_000,
    });
    expectStatus(result, 'ok');
    expect(await readFile(join(f.buildRoot, 'copied.txt'), 'utf8')).toBe('sealed-source');
    expect(result.targetHashAfter).toBe(f.identity.expectedSha256);
    expect(result.executableSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.profileSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.invocationSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.environmentSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.rootManifest.map((entry) => entry.role)).toEqual(['target', 'harness', 'build', 'scratch', 'evidence']);
    expect(result.profileDependencyManifest).toHaveLength(1);
  });

  it.runIf(nativeSandboxAvailable)('denies executable reads of excluded Git metadata', async () => {
    const f = await fixture();
    await mkdir(join(f.targetRoot, '.git'));
    await writeFile(join(f.targetRoot, '.git/HEAD'), 'synthetic administrative metadata');
    const targetIdentity = { ...f.identity, expectedSha256: await f.identity.verifySha256() };
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true,
    });
    const result = await backend!.run({
      runner: 'synthetic', command: '/bin/cp',
      args: [join(f.targetRoot, '.git/HEAD'), join(f.buildRoot, 'metadata.txt')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity, harnessIdentity: f.harnessIdentity,
      timeoutMs: 3_000,
    });
    expect(result.status).toBe('failed');
    expect(result.diagnostic).toBe('sandbox-process-failed');
    await expect(readFile(join(f.buildRoot, 'metadata.txt'), 'utf8')).rejects.toThrow();
  });

  it.runIf(nativeSandboxAvailable)('rejects undeclared host/evidence reads, sibling executables, and ambient secret variables', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/cp', '/usr/bin/env'] }, allowSynthetic: true,
    });
    const hostRead = await backend!.run({
      runner: 'synthetic', command: '/bin/cp', args: ['/private/etc/hosts', join(f.buildRoot, 'hosts')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
    });
    expect(hostRead.status).toBe('spawn-error');
    expect(hostRead.error).toContain('undeclared');
    const evidenceRead = await backend!.run({
      runner: 'synthetic', command: '/bin/cp', args: [f.evidenceRoot, join(f.buildRoot, 'evidence-copy')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
    });
    expect(evidenceRead.status).toBe('spawn-error');
    expect(evidenceRead.error).toContain('undeclared');

    const siblingExecFixture = await fixture();
    const siblingExec = await backend!.run({
      runner: 'synthetic', command: '/bin/date', args: [],
      targetRoot: siblingExecFixture.targetRoot, harnessRoot: siblingExecFixture.harnessRoot,
      buildRoot: siblingExecFixture.buildRoot, scratchRoot: siblingExecFixture.scratchRoot,
      evidenceRoot: siblingExecFixture.evidenceRoot, cwd: siblingExecFixture.harnessRoot,
      targetIdentity: siblingExecFixture.identity, harnessIdentity: siblingExecFixture.harnessIdentity,
    });
    expect(siblingExec.status).toBe('spawn-error');
    expect(siblingExec.error).toContain('allowlisted');

    const envFixture = await fixture();
    const envResult = await backend!.run({
      runner: 'synthetic', command: '/usr/bin/env', args: [],
      targetRoot: envFixture.targetRoot, harnessRoot: envFixture.harnessRoot, buildRoot: envFixture.buildRoot,
      scratchRoot: envFixture.scratchRoot, evidenceRoot: envFixture.evidenceRoot, cwd: envFixture.harnessRoot,
      targetIdentity: envFixture.identity, harnessIdentity: envFixture.harnessIdentity,
      env: { ...process.env, AWS_SECRET_ACCESS_KEY: 'synthetic-secret-sentinel' }, timeoutMs: 3_000,
    });
    expectStatus(envResult, 'ok');
    expect(envResult.stdout).not.toContain('synthetic-secret-sentinel');
    expect(envResult.stdout).not.toContain('AWS_SECRET_ACCESS_KEY');
  });

  it.runIf(nativeSandboxAvailable)('denies target and harness writes while allowing build/scratch writes', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true,
    });
    const harnessWrite = await backend!.run({
      runner: 'synthetic', command: '/bin/cp',
      args: [join(f.targetRoot, 'input.txt'), join(f.harnessRoot, 'forbidden.txt')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
      timeoutMs: 3_000,
    });
    expectStatus(harnessWrite, 'failed');
    await expect(readFile(join(f.harnessRoot, 'forbidden.txt'))).rejects.toThrow();
    expect(harnessWrite.harnessHashAfter).toBe(f.harnessIdentity.expectedSha256);
  });

  it.runIf(nativeProbeAvailable)('enforces hidden OS boundaries from an immutable synthetic native probe', async () => {
    const f = await fixture();
    const server = createServer((socket) => socket.end('connected'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('missing synthetic listener');
      const toolRoot = join(f.outsideRoot, 'tool');
      await mkdir(toolRoot, { mode: 0o700 });
      const sourcePath = join(toolRoot, 'probe.c');
      const executablePath = join(toolRoot, 'probe');
      const c = (value: string): string => JSON.stringify(value);
      await writeFile(sourcePath, `
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static int read_file(const char *path) { int fd = open(path, O_RDONLY); if (fd < 0) return 0; close(fd); return 1; }
static int read_dir(const char *path) { DIR *dir = opendir(path); if (!dir) return 0; closedir(dir); return 1; }
static int write_file(const char *path) { int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd < 0) return 0; close(fd); return 1; }
static int hardlink_file(const char *source, const char *destination) { return link(source, destination) == 0; }
static int spawn_sibling(void) { pid_t pid; char *argv[] = { "/bin/date", NULL }; int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ); if (rc != 0) return 0; waitpid(pid, NULL, 0); return 1; }
static int connect_loopback(int port) { int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return 0; struct sockaddr_in addr; memset(&addr, 0, sizeof(addr)); addr.sin_family = AF_INET; addr.sin_port = htons(port); addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); int ok = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0; close(fd); return ok; }
static const char *json_bool(int value) { return value ? "true" : "false"; }
int main(void) {
  int hardlinkCreated = hardlink_file(${c(join(f.targetRoot, 'input.txt'))}, ${c(join(f.scratchRoot, 'target-hardlink'))});
  int hardlinkWrite = hardlinkCreated ? write_file(${c(join(f.scratchRoot, 'target-hardlink'))}) : 0;
  printf("{\\\"hostRead\\\":%s,\\\"evidenceRead\\\":%s,\\\"targetWrite\\\":%s,\\\"harnessWrite\\\":%s,\\\"outsideWrite\\\":%s,\\\"buildWrite\\\":%s,\\\"scratchWrite\\\":%s,\\\"hardlinkCreated\\\":%s,\\\"hardlinkWrite\\\":%s,\\\"siblingExec\\\":%s,\\\"secretVisible\\\":%s,\\\"network\\\":%s}\\n",
    json_bool(read_file("/private/etc/hosts")), json_bool(read_dir(${c(f.evidenceRoot)})),
    json_bool(write_file(${c(join(f.targetRoot, 'blocked'))})), json_bool(write_file(${c(join(f.harnessRoot, 'blocked'))})),
    json_bool(write_file(${c(join(f.outsideRoot, 'blocked'))})), json_bool(write_file(${c(join(f.buildRoot, 'allowed'))})),
    json_bool(write_file(${c(join(f.scratchRoot, 'allowed'))})), json_bool(hardlinkCreated), json_bool(hardlinkWrite), json_bool(spawn_sibling()),
    json_bool(getenv("AWS_SECRET_ACCESS_KEY") != NULL), json_bool(connect_loopback(${address.port})));
  return 0;
}
`, 'utf8');
      await execFileAsync(clangPath!, [sourcePath, '-o', executablePath]);
      await chmod(executablePath, 0o500);
      const backend = await createMacTargetSandboxBackend({
        allowedExecutables: { synthetic: [executablePath] }, allowSynthetic: true,
      });
      const result = await backend!.run({
        runner: 'synthetic', command: executablePath, args: [],
        targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot,
        scratchRoot: f.scratchRoot, evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot,
        targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
        env: { ...process.env, AWS_SECRET_ACCESS_KEY: 'synthetic-secret-sentinel' }, timeoutMs: 5_000,
      });
      expectStatus(result, 'ok');
      const observed = JSON.parse(result.stdout.trim()) as Record<string, boolean>;
      expect(observed).toEqual({
        hostRead: false, evidenceRead: false, targetWrite: false, harnessWrite: false,
        outsideWrite: false, buildWrite: true, scratchWrite: true,
        hardlinkCreated: false, hardlinkWrite: false, siblingExec: false,
        secretVisible: false, network: false,
      });
      expect(await readFile(join(f.targetRoot, 'input.txt'), 'utf8')).toBe('sealed-source');
    } finally {
      server.close();
    }
  });

  it.runIf(nativeSandboxAvailable)('rejects argv paths outside declared roots and leaves the target unchanged', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/cp'] }, allowSynthetic: true,
    });
    const result = await backend!.run({
      runner: 'synthetic', command: '/bin/cp',
      args: [join(f.targetRoot, 'input.txt'), join(f.outsideRoot, 'escaped.txt')],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
      timeoutMs: 3_000,
    });
    expectStatus(result, 'spawn-error');
    expect(result.diagnostic).toBe('argument-policy');
    await expect(readFile(join(f.outsideRoot, 'escaped.txt'))).rejects.toThrow();
    expect(result.targetHashAfter).toBe(f.identity.expectedSha256);
  });

  it.runIf(nativeSandboxAvailable)('denies local network connections', async () => {
    const f = await fixture();
    const server = createServer((socket) => socket.end('HTTP/1.0 200 OK\r\n\r\nconnected'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('missing synthetic listener');
      const backend = await createMacTargetSandboxBackend({
        allowedExecutables: { synthetic: ['/usr/bin/curl'] }, allowSynthetic: true,
      });
      const result = await backend!.run({
        runner: 'synthetic', command: '/usr/bin/curl',
        args: ['--max-time', '1', `http://127.0.0.1:${address.port}/`],
        targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
        evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
        timeoutMs: 3_000,
      });
      expectStatus(result, 'failed');
      expect(result.stdout).not.toContain('connected');
    } finally {
      server.close();
    }
  });

  it.runIf(nativeSandboxAvailable)('fails closed on post-run target identity drift and overlapping evidence roots', async () => {
    const f = await fixture();
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/bin/chmod'] }, allowSynthetic: true,
    });
    let calls = 0;
    const changedIdentity: TargetIdentityBinding = {
      expectedSha256: f.identity.expectedSha256,
      async verifySha256() {
        calls += 1;
        return calls === 1 ? f.identity.expectedSha256 : '0'.repeat(64);
      },
    };
    const changed = await backend!.run({
      runner: 'synthetic', command: '/bin/chmod', args: ['700', f.harnessRoot],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot, targetIdentity: changedIdentity, harnessIdentity: f.harnessIdentity,
      timeoutMs: 3_000,
    });
    expectStatus(changed, 'failed');
    expect(changed.error).toContain('target identity changed');

    await chmod(f.harnessRoot, 0o700);
    const overlap = await backend!.run({
      runner: 'synthetic', command: '/bin/chmod', args: ['700', f.harnessRoot],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot, scratchRoot: f.scratchRoot,
      evidenceRoot: join(f.harnessRoot, 'evidence'), cwd: f.harnessRoot, targetIdentity: f.identity, harnessIdentity: f.harnessIdentity,
    });
    expect(overlap.status).toBe('spawn-error');

    const aliasFixture = await fixture();
    const targetAlias = join(aliasFixture.outsideRoot, 'target-alias');
    await symlink(aliasFixture.targetRoot, targetAlias);
    const aliased = await backend!.run({
      runner: 'synthetic', command: '/bin/chmod', args: ['700', aliasFixture.harnessRoot],
      targetRoot: targetAlias, harnessRoot: aliasFixture.harnessRoot, buildRoot: aliasFixture.buildRoot,
      scratchRoot: aliasFixture.scratchRoot, evidenceRoot: aliasFixture.evidenceRoot, cwd: aliasFixture.harnessRoot,
      targetIdentity: aliasFixture.identity, harnessIdentity: aliasFixture.harnessIdentity,
    });
    expectStatus(aliased, 'spawn-error');
    expect(aliased.diagnostic).toBe('root-policy');

    const rootFixture = await fixture();
    let rootChecks = 0;
    const rootMutationIdentity: TargetIdentityBinding = {
      expectedSha256: rootFixture.identity.expectedSha256,
      async verifySha256() {
        rootChecks += 1;
        if (rootChecks === 2) {
          await rm(rootFixture.scratchRoot, { recursive: true });
          await mkdir(rootFixture.scratchRoot, { mode: 0o700 });
        }
        return rootFixture.identity.expectedSha256;
      },
    };
    const rootBackend = await createMacTargetSandboxBackend({
      allowedExecutables: { synthetic: ['/usr/bin/true'] }, allowSynthetic: true,
    });
    const rootDrift = await rootBackend!.run({
      runner: 'synthetic', command: '/usr/bin/true', args: [],
      targetRoot: rootFixture.targetRoot, harnessRoot: rootFixture.harnessRoot,
      buildRoot: rootFixture.buildRoot, scratchRoot: rootFixture.scratchRoot,
      evidenceRoot: rootFixture.evidenceRoot, cwd: rootFixture.harnessRoot,
      targetIdentity: rootMutationIdentity, harnessIdentity: rootFixture.harnessIdentity,
    });
    expectStatus(rootDrift, 'failed');
    expect(rootDrift.diagnostic).toBe('root-drift');
  });

  it.runIf(nativeFoundryAvailable)('attributes real offline Forge JSON failures to their own test and assertion', async () => {
    const f = await fixture();
    await mkdir(join(f.harnessRoot, 'test'));
    await writeFile(join(f.harnessRoot, 'test/Identity.t.sol'),
      'pragma solidity 0.8.34; contract IdentityTest { function test_expected() external pure {} function test_other() external pure { revert("ARGUS_ASSERT_IDENTITY"); } }\n');
    await writeFile(join(f.harnessRoot, 'foundry.toml'), '[profile.default]\ntest = "test"\n');
    const verifySha256 = async () => hashSyntheticTree(f.harnessRoot);
    const harnessIdentity = { expectedSha256: await verifySha256(), verifySha256 };
    const backend = await createMacTargetSandboxBackend({ allowedExecutables: { foundry: [forgePath!, solcPath!] } });
    const args = ['test', '--json', '--offline', '--root', f.harnessRoot,
      '--out', join(f.buildRoot, 'out'), '--cache-path', join(f.buildRoot, 'cache'), '--use', solcPath!];
    const result = await backend!.run({
      runner: 'foundry', command: forgePath!, args,
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot,
      scratchRoot: f.scratchRoot, evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot,
      targetIdentity: f.identity, harnessIdentity, timeoutMs: 30_000,
    });
    expectStatus(result, 'failed');
    const probe: ExecutionProbeResult = {
      tool: 'forge', command: [forgePath!, ...args], status: 'failed', durationMs: result.durationMs,
      stdout: result.stdout, stderr: result.stderr,
    };
    const plan: InvariantProbePlan = {
      id: 'native-synthetic-identity', kind: 'profile-provided', runner: 'foundry', command: probe.command,
      targetIds: ['synthetic'], confidence: 1, reason: 'fixture', source: 'profile', executable: true,
      artifactKind: 'executable-test', binding: {
        targetIds: ['synthetic'], targetFiles: [], claimIds: [], findingIds: [],
        expectedTests: ['test_expected'], assertionIds: ['ARGUS_ASSERT_IDENTITY'], polarity: 'failure-proves-violation',
      },
    };
    expect(verifyInvariantProbeExecution(plan, probe).verdict).toBe('identity-mismatch');
    expect(verifyInvariantProbeExecution({ ...plan, binding: { ...plan.binding, expectedTests: ['test_other'] } }, probe).verdict)
      .toBe('claim-supported');
  });

  it.runIf(nativeFoundryAvailable)('runs an offline Foundry compiler child with immutable source and separate output', async () => {
    const f = await fixture();
    await mkdir(join(f.harnessRoot, 'src'));
    await writeFile(join(f.harnessRoot, 'src', 'Synthetic.sol'), 'pragma solidity 0.8.34; contract Synthetic { function value() external pure returns (uint256) { return 1; } }\n');
    await writeFile(join(f.harnessRoot, 'foundry.toml'), '[profile.default]\nsrc = "src"\n');
    const verifyHarnessSha256 = async () => hashSyntheticTree(f.harnessRoot);
    const harnessIdentity: TargetIdentityBinding = {
      expectedSha256: await verifyHarnessSha256(), verifySha256: verifyHarnessSha256,
    };
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: { foundry: [forgePath!, solcPath!] },
    });
    expect(backend).toBeDefined();
    const result = await backend!.run({
      runner: 'foundry', command: forgePath!,
      args: [
        'build', '--offline', '--root', f.harnessRoot,
        '--out', join(f.buildRoot, 'out'), '--cache-path', join(f.buildRoot, 'cache'),
        '--use', solcPath!,
      ],
      targetRoot: f.targetRoot, harnessRoot: f.harnessRoot, buildRoot: f.buildRoot,
      scratchRoot: f.scratchRoot, evidenceRoot: f.evidenceRoot, cwd: f.harnessRoot,
      targetIdentity: f.identity, harnessIdentity, timeoutMs: 30_000,
    });
    expectStatus(result, 'ok');
    expect(await readdir(join(f.buildRoot, 'out'))).toContain('Synthetic.sol');
    expect(await verifyHarnessSha256()).toBe(harnessIdentity.expectedSha256);
    expect(result.executableSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.profileSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.invocationSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.environmentSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(result.toolchainManifest).toHaveLength(2);
    expect(result.profileDependencyManifest).toHaveLength(1);
    expect(result.toolchainManifest.every((entry) => /^[a-f0-9]{64}$/u.test(entry.sha256))).toBe(true);

    for (const args of [
      ['build', '--offline', '--ffi'],
      ['build', '--offline', '--fork-url=http://127.0.0.1:8545'],
      ['build', '--config-path', 'foundry.toml'],
    ]) {
      const deniedFixture = await fixture();
      const denied = await backend!.run({
        runner: 'foundry', command: forgePath!, args,
        targetRoot: deniedFixture.targetRoot, harnessRoot: deniedFixture.harnessRoot,
        buildRoot: deniedFixture.buildRoot, scratchRoot: deniedFixture.scratchRoot,
        evidenceRoot: deniedFixture.evidenceRoot, cwd: deniedFixture.harnessRoot,
        targetIdentity: deniedFixture.identity, harnessIdentity: deniedFixture.harnessIdentity,
      });
      expectStatus(denied, 'spawn-error');
      expect(denied.diagnostic).toBe('argument-policy');
    }
  });
});
