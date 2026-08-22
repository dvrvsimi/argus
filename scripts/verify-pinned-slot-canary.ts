#!/usr/bin/env node

import { createHash, randomUUID } from 'node:crypto';
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  readlink,
  realpath,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';

import {
  hashPinnedRuntimeTrees,
  prepareTargetExecution,
} from '../src/inspection/target-execution-manifest.js';
import { createMacTargetSandboxBackend } from '../src/inspection/target-sandbox.js';
import { loadSlotGraph, type SandboxedProcessInvoker } from '../src/static-analysis/slot-graph-loader.js';
import { createTargetExecutionContext } from '../src/utils/execution-context.js';

interface CanaryArgs {
  target: string;
  executionManifest: string;
}

function parseArgs(argv: readonly string[]): CanaryArgs {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag?.startsWith('--') || !value || value.startsWith('--')) {
      throw new Error('usage: verify-pinned-slot-canary --target PATH --execution-manifest PATH');
    }
    values.set(flag, value);
  }
  const target = values.get('--target');
  const executionManifest = values.get('--execution-manifest');
  if (!target || !executionManifest || values.size !== 2) {
    throw new Error('usage: verify-pinned-slot-canary --target PATH --execution-manifest PATH');
  }
  return { target: resolve(target), executionManifest: resolve(executionManifest) };
}

async function hashFile(path: string): Promise<string> {
  return createHash('sha256').update(await readFile(path)).digest('hex');
}

async function hashTree(root: string): Promise<string> {
  const entries: Array<{ path: string; kind: 'file' | 'link'; value: string }> = [];
  const walk = async (dir: string, prefix = ''): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const path = join(dir, entry.name);
      if (entry.isDirectory()) await walk(path, relative);
      else if (entry.isFile()) entries.push({ path: relative, kind: 'file', value: await hashFile(path) });
      else if (entry.isSymbolicLink()) entries.push({ path: relative, kind: 'link', value: await readlink(path) });
      else throw new Error(`unsupported synthetic canary entry: ${relative}`);
    }
  };
  await walk(root);
  entries.sort((left, right) => left.path.localeCompare(right.path));
  return createHash('sha256').update(JSON.stringify(entries)).digest('hex');
}

async function listRelativeEntries(root: string, limit = 64): Promise<string[]> {
  const paths: string[] = [];
  const walk = async (dir: string, prefix = ''): Promise<void> => {
    if (paths.length >= limit) return;
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (paths.length >= limit) return;
      const relativePath = prefix ? `${prefix}/${entry.name}` : entry.name;
      paths.push(entry.isDirectory() ? `${relativePath}/` : relativePath);
      if (entry.isDirectory()) await walk(join(dir, entry.name), relativePath);
    }
  };
  await walk(root);
  return paths;
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const prepared = await prepareTargetExecution(
    args.target,
    args.executionManifest,
    `slot-canary-${randomUUID()}`,
  );
  const analyzer = prepared.analyzer;
  if (!analyzer) {
    await prepared.dispose();
    throw new Error('execution manifest has no pinned analyzer boundary');
  }

  const disposableRoot = await mkdtemp(join(tmpdir(), 'argus-slot-canary-'));
  let context: Awaited<ReturnType<typeof createTargetExecutionContext>> | undefined;
  try {
    const targetRoot = join(disposableRoot, 'target');
    const harnessRoot = join(disposableRoot, 'harness');
    const sourceRoot = join(targetRoot, 'src');
    const harnessSourceRoot = join(harnessRoot, 'src');
    await Promise.all([mkdir(sourceRoot, { recursive: true }), mkdir(harnessSourceRoot, { recursive: true })]);
    const canarySource = [
      '// SPDX-License-Identifier: MIT',
      'pragma solidity 0.8.29;',
      'contract SlotPairCanary {',
      '    uint256 private value;',
      '    function writeThenRead(uint256 next) external returns (uint256) {',
      '        value = next;',
      '        return readValue();',
      '    }',
      '    function readValue() public view returns (uint256) {',
      '        return value;',
      '    }',
      '}',
      '',
    ].join('\n');
    await Promise.all([
      writeFile(join(sourceRoot, 'SlotPairCanary.sol'), canarySource),
      writeFile(join(harnessSourceRoot, 'SlotPairCanary.sol'), canarySource),
    ]);
    await writeFile(join(harnessRoot, 'foundry.toml'), [
      '[profile.default]',
      'src = "src"',
      'out = "out"',
      'cache_path = "cache"',
      'build_info = true',
      'build_info_path = "out/build-info"',
      'offline = true',
      'auto_detect_solc = false',
      '',
    ].join('\n'));
    const [canonicalTarget, canonicalHarness] = await Promise.all([
      realpath(targetRoot), realpath(harnessRoot),
    ]);
    const targetSha256 = await hashTree(canonicalTarget);
    const harnessSha256 = await hashTree(canonicalHarness);
    const targetIdentity = { expectedSha256: targetSha256, verifySha256: () => hashTree(canonicalTarget) };
    const harnessIdentity = { expectedSha256: harnessSha256, verifySha256: () => hashTree(canonicalHarness) };
    const slitherExecutables = [...new Set([
      analyzer.solcPath,
      prepared.harness.foundry.forgePath,
      analyzer.pythonPath,
      analyzer.pythonLauncherPath,
      analyzer.slitherPath,
    ])];
    const backend = await createMacTargetSandboxBackend({
      allowedExecutables: {
        foundry: [prepared.harness.foundry.forgePath, analyzer.solcPath],
        slither: slitherExecutables,
      },
      allowedSlitherScripts: analyzer.scriptPaths,
      runtimeReadRoots: [...analyzer.runtimeRoots, ...analyzer.scriptPaths],
    });
    if (!backend) throw new Error('native macOS analyzer sandbox is unavailable');
    context = await createTargetExecutionContext({}, { sandboxBackend: backend });

    const compileRunRoot = await realpath(await mkdtemp(join(disposableRoot, 'compile-')));
    const compileBuildRoot = join(compileRunRoot, 'build');
    const compileScratchRoot = join(compileRunRoot, 'scratch');
    const compileEvidenceRoot = join(compileRunRoot, 'evidence');
    await Promise.all([compileBuildRoot, compileScratchRoot, compileEvidenceRoot]
      .map((path) => mkdir(path, { mode: 0o700 })));
    const compileResult = await context.run({
      runner: 'foundry',
      command: prepared.harness.foundry.forgePath,
      args: [
        'build', '--build-info', '--force', '--offline',
      ],
      targetRoot: canonicalTarget,
      harnessRoot: canonicalHarness,
      buildRoot: compileBuildRoot,
      scratchRoot: compileScratchRoot,
      evidenceRoot: compileEvidenceRoot,
      cwd: canonicalHarness,
      env: {
        ...context.envFor('foundry'),
        FOUNDRY_SOLC: analyzer.solcPath,
        FOUNDRY_OUT: join(compileBuildRoot, 'out'),
        FOUNDRY_CACHE_PATH: join(compileBuildRoot, 'cache'),
        FOUNDRY_BUILD_INFO_PATH: join(compileBuildRoot, 'out', 'build-info'),
        FOUNDRY_OFFLINE: 'true',
        FOUNDRY_AUTO_DETECT_SOLC: 'false',
      },
      targetIdentity,
      harnessIdentity,
    });
    if (compileResult.status !== 'ok' || compileResult.code !== 0) {
      throw new Error(`sandboxed Foundry canary preflight failed (${compileResult.diagnostic}): ${compileResult.stderr.slice(-500)}`);
    }
    const compileEntries = await listRelativeEntries(compileBuildRoot);
    if (!compileEntries.some((entry) => entry.startsWith('out/build-info/'))) {
      throw new Error(`sandboxed Foundry canary emitted no build-info artifacts: ${JSON.stringify(compileEntries)}`);
    }

    let lastExtractorBuildEntries: string[] = [];
    const invoker: SandboxedProcessInvoker = async (request) => {
      const runRoot = await realpath(await mkdtemp(join(disposableRoot, 'run-')));
      const buildRoot = join(runRoot, 'build');
      const scratchRoot = join(runRoot, 'scratch');
      const evidenceRoot = join(runRoot, 'evidence');
      await Promise.all([buildRoot, scratchRoot, evidenceRoot].map((path) => mkdir(path, { mode: 0o700 })));
      const [runtimeBefore, scriptHashesBefore] = await Promise.all([
        hashPinnedRuntimeTrees(analyzer.runtimeRoots),
        Promise.all(Object.entries(analyzer.scriptPins).map(async ([path, expected]) => ({
          path, expected, observed: await hashFile(path),
        }))),
      ]);
      const requestArgs = request.args.map((arg) => {
        if (!arg.startsWith('/')) return arg;
        const absolute = resolve(arg);
        if (absolute !== canonicalTarget && !absolute.startsWith(`${canonicalTarget}${sep}`)) return arg;
        return join(canonicalHarness, relative(canonicalTarget, absolute));
      });
      const seedFiles: Array<{ source: string; relativeDestination: string }> = [{
        source: analyzer.solcPath,
        relativeDestination: `.solc-select/artifacts/solc-${analyzer.compilerVersion}/solc-${analyzer.compilerVersion}`,
      }];
      const scopeIndex = requestArgs.indexOf('--scope-file');
      if (scopeIndex >= 0 && requestArgs[scopeIndex + 1]) {
        const scopePath = requestArgs[scopeIndex + 1]!;
        const info = await lstat(scopePath);
        const parsed = JSON.parse(await readFile(scopePath, 'utf8')) as unknown;
        if (!info.isFile() || info.isSymbolicLink() || !Array.isArray(parsed) ||
          !parsed.every((entry): entry is string => typeof entry === 'string')) {
          throw new Error('synthetic scope sidecar is not a bounded string array');
        }
        seedFiles.push({ source: scopePath, relativeDestination: 'scope-files.json' });
        requestArgs[scopeIndex + 1] = join(scratchRoot, 'scope-files.json');
      }
      const useScratchCwd = request.command === analyzer.slitherPath || basename(request.command) === 'slither' ||
        (requestArgs[0] === '-m' && requestArgs[1] === 'slither');
      const result = await context!.run({
        runner: 'slither',
        command: request.command === 'solc' ? analyzer.solcPath : request.command,
        args: requestArgs,
        targetRoot: canonicalTarget,
        harnessRoot: canonicalHarness,
        buildRoot,
        scratchRoot,
        evidenceRoot,
        cwd: useScratchCwd ? scratchRoot : canonicalHarness,
        env: {
          ...context!.envFor('slither'),
          PYTHONPATH: analyzer.sitePackagesPath,
          SOLC_PATH: analyzer.solcPath,
          SOLC_VERSION: analyzer.compilerVersion,
          FOUNDRY_SOLC: analyzer.solcPath,
          FOUNDRY_OUT: join(buildRoot, 'out'),
          FOUNDRY_CACHE_PATH: join(buildRoot, 'cache'),
          FOUNDRY_BUILD_INFO_PATH: join(buildRoot, 'out', 'build-info'),
          FOUNDRY_OFFLINE: 'true',
          FOUNDRY_AUTO_DETECT_SOLC: 'false',
          PATH: [...new Set(slitherExecutables.map(dirname))].join(':'),
        },
        timeoutMs: request.timeoutMs,
        targetIdentity,
        harnessIdentity,
        seedFiles,
        seedSourceRoots: [context!.tempDir],
      });
      if (requestArgs[0]?.endsWith('/slither-slot-graph.py')) {
        lastExtractorBuildEntries = await listRelativeEntries(buildRoot);
      }
      const [runtimeAfter, scriptHashesAfter] = await Promise.all([
        hashPinnedRuntimeTrees(analyzer.runtimeRoots),
        Promise.all(Object.entries(analyzer.scriptPins).map(async ([path, expected]) => ({
          path, expected, observed: await hashFile(path),
        }))),
      ]);
      if (runtimeBefore !== analyzer.runtimeSha256 || runtimeAfter !== analyzer.runtimeSha256 ||
        [...scriptHashesBefore, ...scriptHashesAfter].some((pin) => pin.observed !== pin.expected)) {
        return { ...result, status: 'failed' as const, error: 'pinned analyzer identity drifted', sandboxOutputRoot: scratchRoot };
      }
      return { ...result, sandboxOutputRoot: scratchRoot };
    };

    const outcome = await loadSlotGraph({
      repoPath: canonicalTarget,
      cacheDir: join(disposableRoot, 'cache'),
      scopeGlobs: ['src/**/*.sol'],
      forceRefresh: true,
      pythonBin: analyzer.pythonPath,
      executionContext: context,
      sandboxInvoker: invoker,
      sandboxIdentity: `pinned-analyzer:${analyzer.identitySha256}`,
    });
    if (!outcome.ok) {
      throw new Error(
        `slot canary failed (${outcome.failure.reason}): ${outcome.failure.detail.slice(0, 400)}; ` +
        `build entries=${JSON.stringify(lastExtractorBuildEntries)}; ` +
        `synthetic trace=${(outcome.failure.stderr ?? '').slice(-1_500)}`,
      );
    }
    const pair = outcome.result.artifact.pairs.find((entry) =>
      entry.slotId.endsWith('::value') && entry.write.function.startsWith('writeThenRead') &&
      entry.read.function.startsWith('readValue'));
    if (!pair) throw new Error('slot canary produced no known value write-to-read pair');
    process.stdout.write(`${JSON.stringify({
      status: 'ok',
      slots: outcome.result.artifact.slots.length,
      writes: outcome.result.artifact.writes.length,
      reads: outcome.result.artifact.reads.length,
      pairs: outcome.result.artifact.pairs.length,
      knownPairObserved: true,
      cacheHit: outcome.result.cacheHit,
      analyzerIdentitySha256: analyzer.identitySha256,
      targetIdentityStable: await targetIdentity.verifySha256() === targetSha256,
      harnessIdentityStable: await harnessIdentity.verifySha256() === harnessSha256,
    })}\n`);
  } finally {
    await context?.dispose();
    await prepared.dispose();
    await rm(disposableRoot, { recursive: true, force: true });
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${JSON.stringify({ status: 'failed', detail: message.slice(0, 2_500) })}\n`);
  process.exitCode = 1;
});
