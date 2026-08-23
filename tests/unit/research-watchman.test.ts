import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { hashExecutionHarnessTree } from '../../src/inspection/target-execution-manifest.js';
import { runResearchWatchman } from '../../src/research/watchman.js';
import type { ResearchWatchmanPlan, RootIdentity } from '../../src/research/watchman-schema.js';

const disposableRoots: string[] = [];

afterEach(async () => {
  delete process.env.AWS_SECRET_ACCESS_KEY;
  await Promise.all(disposableRoots.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function fixture(): Promise<{
  root: string;
  targetRoot: string;
  harnessRoot: string;
  outputParent: string;
  targetIdentity: RootIdentity;
  harnessSha256: string;
}> {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-watchman-test-')));
  disposableRoots.push(root);
  const targetRoot = join(root, 'target');
  const harnessRoot = join(root, 'harness');
  const outputParent = join(root, 'output');
  await Promise.all([targetRoot, harnessRoot, outputParent].map((path) => mkdir(path, { mode: 0o700 })));
  const targetBytes = Buffer.from('sealed-target-fixture', 'utf8');
  await writeFile(join(targetRoot, 'input.txt'), targetBytes);
  await writeFile(join(harnessRoot, 'harness.txt'), 'sealed-harness-fixture');
  const fileSha256 = createHash('sha256').update(targetBytes).digest('hex');
  const aggregate = createHash('sha256').update('input.txt').update('\0').update(targetBytes).update('\0').digest('hex');
  const targetIdentity: RootIdentity = {
    root: targetRoot,
    expectedSha256: aggregate,
    files: [{ path: 'input.txt', bytes: targetBytes.byteLength, sha256: fileSha256 }],
  };
  const harnessSha256 = await hashExecutionHarnessTree(harnessRoot, targetRoot);
  return { root, targetRoot, harnessRoot, outputParent, targetIdentity, harnessSha256 };
}

async function writePlan(root: string, plan: ResearchWatchmanPlan): Promise<string> {
  const path = join(root, `${plan.taskId}.json`);
  await writeFile(path, `${JSON.stringify(plan)}\n`, { mode: 0o600 });
  return path;
}

function syntheticPlan(
  f: Awaited<ReturnType<typeof fixture>>,
  taskId: string,
  action: Extract<ResearchWatchmanPlan['action'], { kind: 'synthetic-fixture' }>,
): ResearchWatchmanPlan {
  return {
    schemaVersion: 1,
    taskId,
    action,
    targetIdentity: f.targetIdentity,
    harnessIdentity: { root: f.harnessRoot, expectedSha256: f.harnessSha256 },
    forbiddenRoots: [],
    outputParent: f.outputParent,
    limits: { maxDoerOutputBytes: 4096, maxArtifactBytes: 1024 * 1024, maxArtifacts: 32 },
  };
}

describe('research watchman two-process rail', () => {
  it('keeps worker streams out of the returned summary and uses a distinct process', async () => {
    const f = await fixture();
    process.env.AWS_SECRET_ACCESS_KEY = 'synthetic-ambient-secret';
    const plan = syntheticPlan(f, 'stream-containment', {
      kind: 'synthetic-fixture',
      stdoutSentinel: 'raw-target-output-sentinel',
      stderrSentinel: 'raw-diagnostic-sentinel',
      probeEnvNames: ['AWS_SECRET_ACCESS_KEY'],
      resultMode: 'valid',
    });
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });

    expect(summary.status).toBe('ok');
    expect(summary.diagnostic).toBe('complete');
    expect(summary.doerPid).not.toBe(summary.watchmanPid);
    expect(summary.metrics.ambientEnvHits).toBe(0);
    expect(summary.identitiesStable).toBe(true);
    expect(JSON.stringify(summary)).not.toContain('raw-target-output-sentinel');
    expect(JSON.stringify(summary)).not.toContain('raw-diagnostic-sentinel');
    const stdout = summary.artifacts.find((item) => item.role === 'stdout');
    const stderr = summary.artifacts.find((item) => item.role === 'stderr');
    expect(stdout?.bytes).toBeGreaterThan(0);
    expect(stderr?.bytes).toBeGreaterThan(0);
    expect(await readFile(stdout!.path, 'utf8')).toBe('raw-target-output-sentinel');
    expect(await readFile(stderr!.path, 'utf8')).toBe('raw-diagnostic-sentinel');
  });

  it('rejects malformed or missing worker results without interpreting streams as success', async () => {
    for (const resultMode of ['malformed', 'missing'] as const) {
      const f = await fixture();
      const plan = syntheticPlan(f, `result-${resultMode}`, {
        kind: 'synthetic-fixture',
        stdoutSentinel: `untrusted-${resultMode}`,
        resultMode,
      });
      const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });
      expect(summary.status).toBe('rejected');
      expect(summary.diagnostic).toBe('doer-result-invalid');
      expect(JSON.stringify(summary)).not.toContain(`untrusted-${resultMode}`);
    }
  });

  it('rejects post-run target drift even when the worker claims success', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'postflight-drift', {
      kind: 'synthetic-fixture',
      mutateRelativeTargetFile: 'input.txt',
      resultMode: 'valid',
    });
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });

    expect(summary.status).toBe('rejected');
    expect(summary.diagnostic).toBe('postflight-drift');
    expect(summary.identitiesStable).toBe(false);
  });

  it('rejects an exact forbidden-root binding before spawning the worker', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'forbidden-root', { kind: 'synthetic-fixture', resultMode: 'valid' });
    plan.forbiddenRoots = [f.targetRoot];
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });

    expect(summary.status).toBe('rejected');
    expect(summary.diagnostic).toBe('preflight-rejected');
    expect(summary.doerPid).toBeNull();
  });

  it('enforces the raw stream byte ceiling after fast worker exit', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'output-ceiling', {
      kind: 'synthetic-fixture',
      stdoutSentinel: 'x'.repeat(256),
      resultMode: 'valid',
    });
    plan.limits.maxDoerOutputBytes = 32;
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });

    expect(summary.status).toBe('failed');
    expect(summary.diagnostic).toBe('doer-output-limit');
    expect(JSON.stringify(summary)).not.toContain('x'.repeat(32));
  });

  it('validates real protocol profiles in the worker and returns counts only', async () => {
    const f = await fixture();
    const plan: ResearchWatchmanPlan = {
      schemaVersion: 1,
      taskId: 'profile-validation',
      action: {
        kind: 'profile-validation',
        profilePaths: [
          resolve('src/knowledge/protocols/synarc.json'),
          resolve('src/knowledge/protocols/arcorapay.json'),
        ],
      },
      forbiddenRoots: [],
      outputParent: f.outputParent,
      limits: { maxDoerOutputBytes: 4096, maxArtifactBytes: 1024 * 1024, maxArtifacts: 32 },
    };
    const summary = await runResearchWatchman(await writePlan(f.root, plan));

    expect(summary.status).toBe('ok');
    expect(summary.metrics).toEqual({ profiles: 2, valid: 2, invalid: 0 });
    expect(summary.doerPid).not.toBe(summary.watchmanPid);
  });
});
