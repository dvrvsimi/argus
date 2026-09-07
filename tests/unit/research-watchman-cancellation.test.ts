import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';

const backend = vi.hoisted(() => ({ run: vi.fn() }));
vi.mock('../../src/inspection/target-sandbox.js', () => ({
  createMacTargetSandboxBackend: async () => backend,
}));

import { hashExecutionHarnessTree } from '../../src/inspection/target-execution-manifest.js';
import { executeResearchDoer } from '../../src/research/watchman-doer.js';
import { DoerResultSchema, type ResearchWatchmanPlan } from '../../src/research/watchman-schema.js';

// Fresh synthetic roots are disposable; no target executable is launched.
const roots: string[] = [];
const originalTmpdir = process.env.TMPDIR;
const originalNonce = process.env.ARGUS_RESEARCH_WATCHMAN_NONCE;
afterEach(async () => {
  if (originalTmpdir === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = originalTmpdir;
  if (originalNonce === undefined) delete process.env.ARGUS_RESEARCH_WATCHMAN_NONCE;
  else process.env.ARGUS_RESEARCH_WATCHMAN_NONCE = originalNonce;
  backend.run.mockReset();
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

it('bridges worker termination into the active sandbox signal and preserves a failed result', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-watchman-cancel-')));
  roots.push(root);
  const target = join(root, 'target');
  const harness = join(root, 'harness');
  const execution = join(root, 'execution');
  await Promise.all([target, harness, execution].map((path) => mkdir(path)));
  await Promise.all(['worker-tmp', 'control', 'build', 'scratch', 'evidence'].map((name) => mkdir(join(execution, name))));
  const digest = (text: string) => createHash('sha256').update(text).digest('hex');
  await writeFile(join(target, 'input.txt'), 'synthetic');
  await writeFile(join(harness, 'harness.txt'), 'synthetic harness');
  const executable = join(root, 'synthetic-tool');
  await writeFile(executable, 'not executed');
  const command = { path: executable, sha256: digest('not executed') };
  const plan: ResearchWatchmanPlan = {
    schemaVersion: 1, taskId: 'cancel-active-sandbox', outputParent: root, forbiddenRoots: [],
    targetIdentity: { root: target, expectedSha256: digest('input.txt\0synthetic\0'),
      files: [{ path: 'input.txt', bytes: 9, sha256: digest('synthetic') }] },
    harnessIdentity: { root: harness, expectedSha256: await hashExecutionHarnessTree(harness, target) },
    action: { kind: 'sandbox', runner: 'foundry', command, allowedExecutables: [command], args: [], cwdRole: 'harness', timeoutMs: 1000,
      outputFiles: ['build/not-produced-before-cancellation.txt'] },
    limits: { maxDoerOutputBytes: 4096, maxArtifactBytes: 4096, maxArtifacts: 8 },
  };
  const planPath = join(root, 'plan.json');
  await writeFile(planPath, JSON.stringify(plan));
  const nonce = 'synthetic-cancellation-nonce-'.repeat(2);
  process.env.TMPDIR = join(execution, 'worker-tmp');
  process.env.ARGUS_RESEARCH_WATCHMAN_NONCE = nonce;
  let signalObserved: AbortSignal | undefined;
  const evidencePath = join(execution, 'evidence/synthetic-cancelled.json');
  await writeFile(evidencePath, '{}');
  let markStarted!: () => void;
  const started = new Promise<void>((resolveStarted) => { markStarted = resolveStarted; });
  backend.run.mockImplementation(async (request: { signal: AbortSignal }) => {
    signalObserved = request.signal;
    markStarted();
    return new Promise((resolveCancelled) => request.signal.addEventListener('abort', () => resolveCancelled({
      status: 'cancelled', code: null, diagnostic: 'sandbox-process',
      stdoutBytes: 17, stderrBytes: 3, evidence: [{ path: evidencePath }],
      targetHashBefore: plan.targetIdentity!.expectedSha256, targetHashAfter: plan.targetIdentity!.expectedSha256,
      harnessHashBefore: plan.harnessIdentity!.expectedSha256, harnessHashAfter: plan.harnessIdentity!.expectedSha256,
      executableSha256: '', profileSha256: '', invocationSha256: '', environmentSha256: '', toolchainManifest: [],
    }), { once: true }));
  });
  const listenersBefore = process.listenerCount('SIGTERM');
  const outcome = executeResearchDoer(planPath, execution, nonce);
  await started;
  expect(signalObserved?.aborted).toBe(false);
  expect(process.listenerCount('SIGTERM')).toBe(listenersBefore + 1);
  const cancelledAt = Date.now();
  process.emit('SIGTERM', 'SIGTERM');
  expect(signalObserved?.aborted).toBe(true);
  expect(await outcome).toMatchObject({ exitCode: 1, stage: 'result-written' });
  expect(Date.now() - cancelledAt).toBeGreaterThanOrEqual(1500);
  expect(process.listenerCount('SIGTERM')).toBe(listenersBefore);
  const result = DoerResultSchema.parse(JSON.parse(await readFile(join(execution, 'control/doer-result.json'), 'utf8')));
  expect(result).toMatchObject({ status: 'failed', diagnostic: 'action-cancelled', sandboxDiagnostic: 'sandbox-process',
    metrics: { stdoutBytes: 17, stderrBytes: 3, evidenceItems: 1 } });
  expect(result.artifacts).toHaveLength(1);
  expect(result.artifacts[0]).toMatchObject({ role: 'sandbox-evidence', path: evidencePath, bytes: 2 });
});
