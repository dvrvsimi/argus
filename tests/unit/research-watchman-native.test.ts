import { createHash, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { hashExecutionHarnessTree } from '../../src/inspection/target-execution-manifest.js';
import { probeMacTargetSandboxAvailability } from '../../src/inspection/target-sandbox.js';
import { runResearchWatchman } from '../../src/research/watchman.js';
import type { ResearchWatchmanPlan } from '../../src/research/watchman-schema.js';
import { resolveExecutable } from '../../src/utils/subprocess.js';

const disposableRoots: string[] = [];
const nativeAvailable = await probeMacTargetSandboxAvailability();
const forge = resolveExecutable('forge', process.env.PATH);
afterEach(async () => {
  await Promise.all(disposableRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

it.runIf(nativeAvailable && Boolean(forge))('starts a real inner sandbox after the doer bootstrap without contaminating fresh roots', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-watchman-native-')));
  disposableRoots.push(root);
  const target = join(root, 'target');
  const harness = join(root, 'harness');
  const outputParent = join(root, 'output');
  await Promise.all([target, harness, outputParent].map((path) => mkdir(path, { mode: 0o700 })));
  const source = Buffer.from('synthetic sealed input');
  await writeFile(join(target, 'input.txt'), source);
  await writeFile(join(harness, 'fixture.txt'), 'synthetic harness');
  const commandPath = await realpath(forge!);
  const command = { path: commandPath, sha256: createHash('sha256').update(await readFile(commandPath)).digest('hex') };
  const plan: ResearchWatchmanPlan = {
    schemaVersion: 1, taskId: randomUUID(), outputParent, forbiddenRoots: [],
    targetIdentity: {
      root: target,
      expectedSha256: createHash('sha256').update('input.txt\0').update(source).update('\0').digest('hex'),
      files: [{ path: 'input.txt', bytes: source.length, sha256: createHash('sha256').update(source).digest('hex') }],
    },
    harnessIdentity: { root: harness, expectedSha256: await hashExecutionHarnessTree(harness, target) },
    action: { kind: 'sandbox', runner: 'foundry', command, allowedExecutables: [command],
      args: ['--version'], cwdRole: 'harness', timeoutMs: 10_000 },
    limits: { maxDoerOutputBytes: 4096, maxArtifactBytes: 1024 * 1024, maxArtifacts: 16 },
  };
  const planPath = join(root, 'plan.json');
  await writeFile(planPath, JSON.stringify(plan));
  const summary = await runResearchWatchman(planPath);
  expect({ status: summary.status, diagnostic: summary.diagnostic }).toEqual({ status: 'ok', diagnostic: 'complete' });
  expect(summary.identitiesStable).toBe(true);
  expect(summary.doerPid).not.toBe(summary.watchmanPid);
  expect(summary.metrics.stdoutBytes).toBeGreaterThan(0);
  expect(summary.artifacts.some((artifact) => artifact.role === 'sandbox-evidence')).toBe(true);
}, 30_000);
