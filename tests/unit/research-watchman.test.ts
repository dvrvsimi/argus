import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, readdir, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { hashExecutionHarnessTree } from '../../src/inspection/target-execution-manifest.js';
import { runResearchWatchman } from '../../src/research/watchman.js';
import type { ResearchWatchmanPlan, RootIdentity } from '../../src/research/watchman-schema.js';
import { verifyWatchmanWorkerRoots } from '../../src/research/watchman-identity.js';

const disposableRoots: string[] = [];
const disposableProcesses: number[] = [];

afterEach(async () => {
  for (const pid of disposableProcesses.splice(0)) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* test-owned process already exited */ }
  }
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

  it('rejects worker-created source additions absent from the pinned inventory', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'postflight-addition', {
      kind: 'synthetic-fixture',
      mutateRelativeTargetFile: 'unlisted.txt',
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
    const streams = summary.artifacts.filter((item) => item.role === 'stdout' || item.role === 'stderr');
    expect(streams.reduce((bytes, item) => bytes + item.bytes, 0)).toBe(32);
    expect((await Promise.all(streams.map((item) => stat(item.path)))).reduce((bytes, info) => bytes + info.size, 0)).toBe(32);
  });

  it.each([
    { stdout: 'abc', stderr: 'def', cap: 6, status: 'ok' },
    { stdout: 'é'.repeat(16), stderr: '界'.repeat(16), cap: 7, status: 'failed' },
    { stdout: '', stderr: 'z'.repeat(4096), cap: 19, status: 'failed' },
  ] as const)('retains at most $cap bytes across both streams ($status)', async ({ stdout, stderr, cap, status }) => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'shared-stream-ceiling', {
      kind: 'synthetic-fixture', stdoutSentinel: stdout, stderrSentinel: stderr, resultMode: 'valid',
    });
    plan.limits.maxDoerOutputBytes = cap;
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });
    expect(summary.status).toBe(status);
    const streams = summary.artifacts.filter((item) => item.role === 'stdout' || item.role === 'stderr');
    const retained = await Promise.all(streams.map((item) => readFile(item.path)));
    expect(retained.reduce((bytes, content) => bytes + content.length, 0)).toBe(cap);
    for (let index = 0; index < streams.length; index++) expect(streams[index]!.bytes).toBe(retained[index]!.length);
  });

  it('also enforces the per-artifact ceiling while retaining worker output', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'artifact-stream-ceiling', { kind: 'synthetic-fixture', stdoutSentinel: 'a'.repeat(128), resultMode: 'valid' });
    plan.limits.maxArtifactBytes = 17;
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });
    expect(summary.diagnostic).toBe('doer-output-limit');
    expect(summary.artifacts.find((item) => item.role === 'stdout')?.bytes).toBe(17);
  });

  it.each(['failed', 'ok', 'stale-artifact', 'oversized-artifact', 'source-drift', 'runtime-drift'] as const)(
    'retains only valid cancellation evidence without clearing supervisor failure (%s)', async (mode) => {
      const f = await fixture();
      const script = join(f.root, 'synthetic-cancelled-result.mjs');
      await writeFile(script, `import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const plan = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const root = process.argv[3];
process.on('SIGTERM', () => {
  const path = join(root, 'evidence/synthetic-accounting.json');
  writeFileSync(path, ${mode === 'oversized-artifact' ? "'x'.repeat(4097)" : "'{}'"});
  const artifact = { role: 'sandbox-evidence', path, bytes: 2,
    sha256: ${mode === 'stale-artifact' ? "'0'.repeat(64)" : "createHash('sha256').update('{}').digest('hex')"} };
  const result = { schemaVersion: 1, taskId: plan.taskId, pid: process.pid, action: 'synthetic-fixture',
    status: ${JSON.stringify(mode === 'ok' ? 'ok' : 'failed')}, diagnostic: 'action-cancelled', exitCode: 0,
    metrics: { retainedAccounting: 17 }, artifacts: [artifact] };
  writeFileSync(join(root, 'control/doer-result.json'), JSON.stringify(result));
  ${mode === 'source-drift' ? "writeFileSync(join(plan.targetIdentity.root, 'input.txt'), 'synthetic drift');" : ''}
  ${mode === 'runtime-drift' ? "writeFileSync(process.argv[1], 'synthetic runtime drift');" : ''}
  process.exit(0);
});
process.stdout.write('x'.repeat(4096));
setInterval(() => {}, 1000);
`);
      const plan = syntheticPlan(f, 'cancelled-supervisor-result', { kind: 'synthetic-fixture', resultMode: 'valid' });
      plan.limits.maxDoerOutputBytes = 32;
      plan.limits.maxArtifactBytes = 4096;
      const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true, doerScriptPath: script });
      expect(summary.status).toBe('failed');
      expect(summary.diagnostic).toBe('doer-output-limit');
      expect(summary.artifacts.find((item) => item.role === 'stdout')?.bytes).toBe(32);
      if (mode === 'failed' || mode === 'ok') {
        expect(summary.metrics).toEqual({ retainedAccounting: 17 });
        expect(summary.artifacts.some((item) => item.role === 'doer-result')).toBe(true);
        expect(summary.artifacts.find((item) => item.role === 'sandbox-evidence')?.bytes).toBe(2);
      } else {
        expect(summary.metrics).toEqual({});
        expect(summary.artifacts.map((item) => item.role).sort()).toEqual(['stderr', 'stdout']);
      }
    },
  );

  it('keeps bootstrap and worker temporary writes out of fresh inner roots', async () => {
    const f = await fixture();
    const plan = syntheticPlan(f, 'worker-temp', { kind: 'synthetic-fixture', probeWorkerTemporaryRoot: true, resultMode: 'valid' });
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true });
    expect(summary.status).toBe('ok');
    expect(summary.metrics).toMatchObject({ workerTempBound: 1, buildEntries: 0, scratchEntries: 0, evidenceEntries: 0 });
    const temp = join(summary.executionRoot, 'worker-tmp');
    expect(await readFile(join(temp, 'synthetic-worker-temp'), 'utf8')).toBe('worker-private');
    for (const role of ['build', 'scratch', 'evidence']) {
      expect(await readdir(join(summary.executionRoot, role))).toEqual([]);
      expect((await stat(join(summary.executionRoot, role))).ino).not.toBe((await stat(temp)).ino);
    }
  });

  it('rejects a worker temporary root aliased to an inner root', async () => {
    const f = await fixture();
    for (const role of ['control', 'build', 'scratch', 'evidence']) await mkdir(join(f.outputParent, role));
    await symlink(join(f.outputParent, 'scratch'), join(f.outputParent, 'worker-tmp'));
    await expect(verifyWatchmanWorkerRoots(f.outputParent)).rejects.toThrow('directory-alias');
  });

  it.runIf(process.platform !== 'win32')('terminates a same-group descendant after overflow even when its leader exits first', async () => {
    const f = await fixture();
    const script = join(f.root, 'synthetic-overflow.mjs');
    await writeFile(script, `import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
const child = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); process.stdout.write('ready'); setInterval(() => {}, 1000);"], { stdio: ['ignore', 'pipe', 'ignore'] });
child.stdout.once('data', () => {
  writeFileSync(join(process.argv[3], 'control/descendant.json'), JSON.stringify({ pid: child.pid }));
  process.stdout.write('x'.repeat(4096));
});
setInterval(() => {}, 1000);
`);
    const plan = syntheticPlan(f, 'overflow-descendant', { kind: 'synthetic-fixture', resultMode: 'valid' });
    plan.limits.maxDoerOutputBytes = 32;
    const summary = await runResearchWatchman(await writePlan(f.root, plan), { allowSynthetic: true, doerScriptPath: script });
    const { pid } = JSON.parse(await readFile(join(summary.executionRoot, 'control/descendant.json'), 'utf8')) as { pid: number };
    disposableProcesses.push(pid);
    expect(summary.diagnostic).toBe('doer-output-limit');
    expect(summary.artifacts.find((item) => item.role === 'stdout')?.bytes).toBe(32);
    await expect.poll(() => {
      try { process.kill(pid, 0); return true; } catch { return false; }
    }, { timeout: 2000 }).toBe(false);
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
