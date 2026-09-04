import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  hashExecutionHarnessTree,
  hashPinnedRuntimeTrees,
  prepareTargetExecution,
} from '../../src/inspection/target-execution-manifest.js';
import { TargetInspectionBroker } from '../../src/inspection/target-inspection.js';
import type { MacTargetSandboxOptions, TargetSandboxBackend, TargetSandboxRequest, TargetSandboxResult } from '../../src/inspection/target-sandbox.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';

const roots: string[] = [];
const commit = '1'.repeat(40);

function sha256(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

const fakeBackend: TargetSandboxBackend = {
  platform: 'darwin-sandbox-exec',
  async run() {
    throw new Error('not invoked by manifest preparation tests');
  },
};

function successfulSandboxResult(request: TargetSandboxRequest): TargetSandboxResult {
  return {
    sandboxed: true, status: 'ok', code: 0, signal: null, stdout: '{}', stderr: '',
    stdoutBytes: 2, stderrBytes: 0, stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
    evidence: [], targetHashBefore: request.targetIdentity.expectedSha256,
    targetHashAfter: request.targetIdentity.expectedSha256,
    harnessHashBefore: request.harnessIdentity.expectedSha256,
    harnessHashAfter: request.harnessIdentity.expectedSha256,
    executableSha256: 'a'.repeat(64), profileSha256: 'b'.repeat(64),
    invocationSha256: 'c'.repeat(64), environmentSha256: 'd'.repeat(64),
    rootManifest: [], toolchainManifest: [], profileDependencyManifest: [], diagnostic: 'complete',
  };
}

async function createFixture(options: { analyzer?: boolean; targetBuildProfilePath?: string } = {}): Promise<{
  root: string;
  target: string;
  manifestPath: string;
  sourcePath: string;
  buildProfileAuxiliaryPath: string;
  analyzerScriptPath?: string;
}> {
  const root = await mkdtemp(join(tmpdir(), 'argus-execution-manifest-test-'));
  roots.push(root);
  const target = join(root, 'target');
  const harness = join(root, 'harness');
  const sourcePath = join(target, 'contracts/src/A.sol');
  const dependencyPath = join(target, 'lib/example/Dep.sol');
  const targetBuildProfilePath = options.targetBuildProfilePath ?? 'foundry.toml';
  const targetBuildProfile = join(target, targetBuildProfilePath);
  const targetBuildProfileDir = targetBuildProfilePath.includes('/')
    ? targetBuildProfilePath.slice(0, targetBuildProfilePath.lastIndexOf('/'))
    : '';
  const buildProfileAuxiliaryRelative = [targetBuildProfileDir, 'remappings.txt'].filter(Boolean).join('/');
  const buildProfileAuxiliaryPath = join(target, buildProfileAuxiliaryRelative);
  const foundryToml = '[profile.default]\nsrc = "src"\n';
  const remappings = '@example/=lib/example/\n';
  const source = '// contract Fake {}\ncontract A { string constant LABEL = "contract NotCode"; }\n';
  const dependency = 'library Dep {}\n';
  const forgePath = join(root, 'forge');
  const compilerPath = join(harness, 'toolchain/solc');
  await Promise.all([
    mkdir(join(target, '.git/refs/heads'), { recursive: true }),
    mkdir(join(target, 'contracts/src'), { recursive: true }),
    mkdir(join(target, 'lib/example'), { recursive: true }),
    mkdir(join(targetBuildProfile, '..'), { recursive: true }),
    mkdir(join(harness, 'toolchain'), { recursive: true }),
  ]);
  await Promise.all([
    writeFile(join(target, '.git/HEAD'), 'ref: refs/heads/main\n'),
    writeFile(join(target, '.git/refs/heads/main'), `${commit}\n`),
    writeFile(targetBuildProfile, foundryToml),
    writeFile(buildProfileAuxiliaryPath, remappings),
    writeFile(sourcePath, source),
    writeFile(dependencyPath, dependency),
    writeFile(join(harness, 'foundry.toml'), foundryToml),
    writeFile(forgePath, 'synthetic-forge'),
    writeFile(compilerPath, 'synthetic-solc'),
  ]);
  await Promise.all([chmod(forgePath, 0o700), chmod(compilerPath, 0o700)]);

  const broker = new TargetInspectionBroker({
    auditId: 'synthetic-source-identity',
    roots: [{ id: 'target', path: target, role: 'target', allowedDirectories: [targetBuildProfilePath] }],
  });
  const gitHead = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
  expect(gitHead.status).toBe('ok');
  expect(gitHead.sourceHash).toMatch(/^[a-f0-9]{64}$/u);

  const forgeSha256 = sha256('synthetic-forge');
  const compilerSha256 = sha256('synthetic-solc');
  const sourceIdentity = {
    schemaVersion: 1,
    auditedSnapshot: {
      commit,
      gitMetadataSha256: gitHead.sourceHash,
      files: [{ path: 'contracts/src/A.sol', bytes: Buffer.byteLength(source), sha256: sha256(source) }],
    },
    dependencyClosure: {
      files: [{ package: '@example/pkg', path: 'Dep.sol', bytes: Buffer.byteLength(dependency), sha256: sha256(dependency) }],
    },
    targetBuildProfile: {
      path: targetBuildProfilePath,
      foundryTomlSha256: sha256(foundryToml),
      files: [{
        path: buildProfileAuxiliaryRelative,
        bytes: Buffer.byteLength(remappings),
        sha256: sha256(remappings),
      }],
    },
    localToolchain: {
      forge: { sha256: forgeSha256 },
      exactSolc: { sha256: compilerSha256 },
    },
  };
  await writeFile(join(harness, 'source-identity.json'), JSON.stringify(sourceIdentity));
  const manifestPath = join(root, 'execution.json');
  const manifest: Record<string, unknown> = {
    schemaVersion: 1,
    targetRoot: 'target',
    harnessRoot: 'harness',
    sourceIdentityPath: 'harness/source-identity.json',
    ...(options.targetBuildProfilePath ? { targetBuildProfilePath } : {}),
    dependencyRoots: { '@example/pkg': 'target/lib/example' },
    expectedHarnessSha256: '',
    foundry: {
      forgePath: 'forge',
      forgeSha256,
      compilerPath: 'harness/toolchain/solc',
      compilerSha256,
    },
  };
  let analyzerScriptPath: string | undefined;
  if (options.analyzer) {
    await mkdir(join(harness, 'src'), { recursive: true });
    await symlink(sourcePath, join(harness, 'src/A.sol'));
    const runtimeRoot = join(root, 'analyzer-runtime');
    const binRoot = join(runtimeRoot, 'bin');
    const sitePackagesPath = join(runtimeRoot, 'lib/python/site-packages');
    const scriptsRoot = join(root, 'scripts');
    analyzerScriptPath = join(scriptsRoot, 'slither-slot-graph.py');
    const probeScriptPath = join(scriptsRoot, 'slither-api-probe.py');
    const semanticScriptPath = join(scriptsRoot, 'slither-semantic.py');
    const callgraphScriptPath = join(scriptsRoot, 'slither-callgraph.py');
    const pythonPath = join(binRoot, 'python');
    const pythonLauncherPath = join(binRoot, 'python-launcher');
    const slitherPath = join(binRoot, 'slither');
    const solcSelectPath = join(binRoot, 'solc-select');
    await Promise.all([
      mkdir(binRoot, { recursive: true }),
      mkdir(sitePackagesPath, { recursive: true }),
      mkdir(scriptsRoot, { recursive: true }),
    ]);
    const files = new Map([
      [pythonPath, 'synthetic-python'],
      [pythonLauncherPath, 'synthetic-python-launcher'],
      [slitherPath, 'synthetic-slither'],
      [solcSelectPath, 'synthetic-solc-select'],
      [analyzerScriptPath, 'print("extract")\n'],
      [probeScriptPath, 'print("probe")\n'],
      [semanticScriptPath, 'print("semantic")\n'],
      [callgraphScriptPath, 'print("callgraph")\n'],
    ]);
    await Promise.all([...files].map(async ([path, contents]) => {
      await writeFile(path, contents);
      await chmod(path, 0o700);
    }));
    manifest.analyzer = {
      compilerVersion: '0.8.29',
      projectRoot: harness,
      scopePathMappings: [{ targetPrefix: 'contracts/src', projectPrefix: 'src' }],
      pythonPath,
      pythonSha256: sha256(files.get(pythonPath)!),
      pythonLauncherPath,
      pythonLauncherSha256: sha256(files.get(pythonLauncherPath)!),
      sitePackagesPath,
      slitherPath,
      slitherSha256: sha256(files.get(slitherPath)!),
      solcPath: compilerPath,
      solcSha256: compilerSha256,
      solcSelectPath,
      solcSelectSha256: sha256(files.get(solcSelectPath)!),
      runtimeRoots: [runtimeRoot],
      runtimeSha256: await hashPinnedRuntimeTrees([runtimeRoot]),
      scriptPaths: [analyzerScriptPath, probeScriptPath, semanticScriptPath, callgraphScriptPath],
      scriptSha256: {
        [analyzerScriptPath]: sha256(files.get(analyzerScriptPath)!),
        [probeScriptPath]: sha256(files.get(probeScriptPath)!),
        [semanticScriptPath]: sha256(files.get(semanticScriptPath)!),
        [callgraphScriptPath]: sha256(files.get(callgraphScriptPath)!),
      },
    };
  }
  manifest.expectedHarnessSha256 = await hashExecutionHarnessTree(harness, target);
  await writeFile(manifestPath, JSON.stringify(manifest));
  return { root, target, manifestPath, sourcePath, buildProfileAuxiliaryPath, analyzerScriptPath };
}

afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('target execution manifest', () => {
  it('prepares a sealed harness and creates fresh disposable run roots', async () => {
    const fixture = await createFixture();
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    });

    expect(await prepared.harness.targetIdentity.verifySha256())
      .toBe(prepared.harness.targetIdentity.expectedSha256);
    expect(await prepared.harness.harnessIdentity.verifySha256())
      .toBe(prepared.harness.harnessIdentity.expectedSha256);
    expect(prepared.harness.harnessFiles).toContain('foundry.toml');
    expect(prepared.harness.foundryTestContracts).toEqual([]);
    const runRoots = await prepared.harness.createRunRoots();
    expect((await stat(runRoots.buildRoot)).isDirectory()).toBe(true);
    expect(new Set(Object.values(runRoots)).size).toBe(3);

    await prepared.dispose();
    await expect(stat(runRoots.buildRoot)).rejects.toThrow();
  });

  it('accounts for Solidity declarations reached through a target-bound harness symlink', async () => {
    const fixture = await createFixture({ analyzer: true });
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-symlink-inventory', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    });

    expect(prepared.harness.foundryTestContracts).toEqual(['A']);
    await prepared.dispose();
  });

  it('binds a nested Foundry build profile without weakening Git-root identity', async () => {
    const fixture = await createFixture({
      targetBuildProfilePath: 'packages/contracts/foundry.toml',
    });
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-nested', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    });

    expect(await prepared.harness.targetIdentity.verifySha256())
      .toBe(prepared.harness.targetIdentity.expectedSha256);
    await prepared.dispose();
  });

  it('rejects a manifest build-profile path that disagrees with source identity', async () => {
    const fixture = await createFixture({
      targetBuildProfilePath: 'packages/contracts/foundry.toml',
    });
    const manifest = JSON.parse(await readFile(fixture.manifestPath, 'utf8')) as Record<string, unknown>;
    manifest.targetBuildProfilePath = 'other/foundry.toml';
    await writeFile(fixture.manifestPath, JSON.stringify(manifest));

    await expect(prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-mismatch', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    })).rejects.toThrow('build-profile path disagrees');
  });

  it('fails closed when a sealed target source changes', async () => {
    const fixture = await createFixture();
    await writeFile(fixture.sourcePath, 'contract Changed {}\n');

    await expect(prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    })).rejects.toThrow('target identity');
  });

  it('fails closed when an auxiliary build-profile file changes', async () => {
    const fixture = await createFixture({
      targetBuildProfilePath: 'packages/contracts/foundry.toml',
    });
    await writeFile(fixture.buildProfileAuxiliaryPath, '@changed/=elsewhere/\n');

    await expect(prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    })).rejects.toThrow('target identity');
  });

  it('pins analyzer identity, compiler version, interpreter, scripts, and runtime roots', async () => {
    const fixture = await createFixture({ analyzer: true });
    let backendOptions: MacTargetSandboxOptions | undefined;
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async (options) => {
        backendOptions = options;
        return fakeBackend;
      },
      forbiddenTargetRoots: [],
    });
    expect(prepared.analyzer?.compilerVersion).toBe('0.8.29');
    expect(prepared.analyzer?.pythonPath).toContain('/analyzer-runtime/bin/python');
    expect(prepared.analyzer?.identitySha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(backendOptions?.allowedSlitherScripts?.some((path) => path.endsWith('/scripts/slither-slot-graph.py'))).toBe(true);
    await prepared.dispose();
  });

  it('fails closed when an analyzer script changes after the manifest was authored', async () => {
    const fixture = await createFixture({ analyzer: true });
    await writeFile(fixture.analyzerScriptPath!, 'print("changed")\n');
    await expect(prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => fakeBackend,
      forbiddenTargetRoots: [],
    })).rejects.toThrow('analyzer script identity');
  });

  it('threads the pinned interpreter and stages only pinned compiler/scope inputs through the sandbox request', async () => {
    const fixture = await createFixture({ analyzer: true });
    let observed: TargetSandboxRequest | undefined;
    const backend: TargetSandboxBackend = {
      platform: 'darwin-sandbox-exec',
      async run(request) {
        observed = request;
        return successfulSandboxResult(request);
      },
    };
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => backend,
      forbiddenTargetRoots: [],
    });
    const context = await createTargetExecutionContext(process.env, { sandboxBackend: prepared.backend });
    try {
      const scopeFile = join(context.tempDir, 'scope.json');
      await writeFile(scopeFile, '["src/A.sol"]');
      const result = await prepared.createAnalyzerInvoker!(context)({
        command: prepared.analyzer!.pythonPath,
        args: [fixture.analyzerScriptPath!, join(fixture.target, 'contracts'), '--scope-file', scopeFile],
      });
      expect(result.status).toBe('ok');
      expect(observed?.command).toBe(prepared.analyzer!.pythonPath);
      expect(observed?.env?.SOLC_VERSION).toBe('0.8.29');
      expect(observed?.env?.VIRTUAL_ENV).toBeUndefined();
      expect(observed?.seedFiles).toHaveLength(2);
      expect(observed?.seedFiles).toContainEqual({
        source: prepared.analyzer!.solcPath,
        relativeDestination: '.solc-select/artifacts/solc-0.8.29/solc-0.8.29',
      });
      expect(observed?.seedFiles).toContainEqual(expect.objectContaining({
        relativeDestination: 'scope-files.json',
      }));
      expect(observed?.args).toContain(prepared.analyzer!.projectRoot);
      expect(observed?.args).not.toContain(join(fixture.target, 'contracts'));
      expect(observed?.args).toContain(join(observed!.scratchRoot, 'scope-files.json'));
      const stagedScope = observed?.seedFiles?.find(({ relativeDestination }) =>
        relativeDestination === 'scope-files.json'
      );
      expect(JSON.parse(await readFile(stagedScope!.source, 'utf8'))).toEqual(['src/A.sol']);
    } finally {
      await context.dispose();
      await prepared.dispose();
    }
  });

  it('rejects analyzer script drift that occurs during execution', async () => {
    const fixture = await createFixture({ analyzer: true });
    const backend: TargetSandboxBackend = {
      platform: 'darwin-sandbox-exec',
      async run(request) {
        await writeFile(fixture.analyzerScriptPath!, 'print("changed during run")\n');
        return successfulSandboxResult(request);
      },
    };
    const prepared = await prepareTargetExecution(fixture.target, fixture.manifestPath, 'audit-test', {
      createBackend: async () => backend,
      forbiddenTargetRoots: [],
    });
    const context = await createTargetExecutionContext(process.env, { sandboxBackend: prepared.backend });
    try {
      const result = await prepared.createAnalyzerInvoker!(context)({
        command: prepared.analyzer!.pythonPath,
        args: [fixture.analyzerScriptPath!, fixture.target],
      });
      expect(result.status).toBe('failed');
      expect(result.error).toContain('runtime identity changed');
    } finally {
      await context.dispose();
      await prepared.dispose();
    }
  });
});
