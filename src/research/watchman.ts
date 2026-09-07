import { randomBytes } from 'node:crypto';
import { spawn, type ChildProcess } from 'node:child_process';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  realpath,
  rename,
  writeFile,
} from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { hashExecutionHarnessTree } from '../inspection/target-execution-manifest.js';
import {
  canonicalDirectoryIdentity,
  directoriesOverlap,
  hashPinnedRuntimePaths,
  sameDirectory,
  sha256File,
  verifyPinnedRoot,
  verifyWatchmanWorkerRoots,
} from './watchman-identity.js';
import {
  DoerResultSchema,
  ResearchWatchmanPlanSchema,
  WatchmanSummarySchema,
  type ArtifactHandle,
  type DoerResult,
  type ResearchWatchmanPlan,
  type WatchmanSummary,
} from './watchman-schema.js';

const MAX_PLAN_BYTES = 1024 * 1024;
const MAX_RESULT_BYTES = 4 * 1024 * 1024;
const moduleDir = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(moduleDir, '../..');
const defaultDoerScript = join(repositoryRoot, 'scripts/research-doer.ts');
const runtimePaths = [
  defaultDoerScript,
  join(repositoryRoot, 'src/research'),
  join(repositoryRoot, 'src/inspection'),
  join(repositoryRoot, 'src/utils'),
  join(repositoryRoot, 'src/context/protocol-schema.ts'),
  join(repositoryRoot, 'package.json'),
  join(repositoryRoot, 'package-lock.json'),
  join(repositoryRoot, 'tsconfig.json'),
  join(repositoryRoot, 'node_modules/tsx'),
  join(repositoryRoot, 'node_modules/esbuild'),
  join(repositoryRoot, 'node_modules/@esbuild/darwin-arm64'),
  join(repositoryRoot, 'node_modules/get-tsconfig'),
  join(repositoryRoot, 'node_modules/resolve-pkg-maps'),
  join(repositoryRoot, 'node_modules/zod'),
] as const;

export interface ResearchWatchmanOptions {
  allowSynthetic?: boolean;
  doerScriptPath?: string;
}

function containedBy(path: string, root: string): boolean {
  return path === root || path.startsWith(`${root}${sep}`);
}

async function readBoundedJson(path: string, maxBytes: number): Promise<unknown> {
  const requested = resolve(path);
  const canonical = await realpath(requested);
  if (canonical !== requested) throw new Error('json-path-alias');
  const info = await lstat(canonical);
  if (!info.isFile() || info.isSymbolicLink() || info.size > maxBytes) throw new Error('json-file-invalid');
  return JSON.parse(await readFile(canonical, 'utf8')) as unknown;
}

async function atomicJson(path: string, value: unknown): Promise<void> {
  const temporary = `${path}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  await rename(temporary, path);
}

function killGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (process.platform !== 'win32' && child.pid) {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch {
      // The process group may already be gone.
    }
  }
  try {
    child.kill(signal);
  } catch {
    // The child may already be gone.
  }
}

async function artifactHandle(role: ArtifactHandle['role'], path: string, executionRoot: string, maxBytes: number): Promise<ArtifactHandle> {
  const requested = resolve(path);
  const canonical = await realpath(requested);
  if (canonical !== requested || !containedBy(canonical, executionRoot)) throw new Error('artifact-path-invalid');
  const info = await lstat(canonical);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error('artifact-not-regular');
  if (info.size > maxBytes) throw new Error('artifact-byte-limit');
  const digest = await sha256File(canonical);
  return { role, path: canonical, bytes: digest.bytes, sha256: digest.sha256 };
}

async function preflight(plan: ResearchWatchmanPlan, executionRoot: string): Promise<void> {
  const outputParent = await canonicalDirectoryIdentity(plan.outputParent);
  if (!containedBy(executionRoot, outputParent.path)) throw new Error('execution-root-outside-parent');
  await verifyWatchmanWorkerRoots(executionRoot);
  if (!plan.targetIdentity || !plan.harnessIdentity) return;

  const target = await verifyPinnedRoot(plan.targetIdentity);
  const targetDirectory = { path: target.root, dev: target.dev, ino: target.ino };
  const harnessDirectory = await canonicalDirectoryIdentity(plan.harnessIdentity.root);
  if (sameDirectory(targetDirectory, harnessDirectory) || directoriesOverlap(targetDirectory.path, harnessDirectory.path)) {
    throw new Error('target-harness-overlap');
  }
  if (directoriesOverlap(outputParent.path, targetDirectory.path) || directoriesOverlap(outputParent.path, harnessDirectory.path)) {
    throw new Error('output-root-overlap');
  }
  for (const forbiddenRoot of plan.forbiddenRoots) {
    const forbidden = await canonicalDirectoryIdentity(forbiddenRoot);
    if (sameDirectory(targetDirectory, forbidden) || sameDirectory(harnessDirectory, forbidden)) {
      throw new Error('forbidden-root-binding');
    }
  }
  const harnessHash = await hashExecutionHarnessTree(harnessDirectory.path, targetDirectory.path);
  if (harnessHash !== plan.harnessIdentity.expectedSha256) throw new Error('harness-identity-preflight');
}

async function postflightStable(plan: ResearchWatchmanPlan): Promise<boolean> {
  if (!plan.targetIdentity || !plan.harnessIdentity) return true;
  try {
    const target = await verifyPinnedRoot(plan.targetIdentity);
    const harness = await realpath(plan.harnessIdentity.root);
    return target.sha256 === plan.targetIdentity.expectedSha256 &&
      await hashExecutionHarnessTree(harness, target.root) === plan.harnessIdentity.expectedSha256;
  } catch {
    return false;
  }
}

async function spawnDoer(input: {
  planPath: string;
  executionRoot: string;
  doerScript: string;
  nonce: string;
  timeoutMs: number;
  maxOutputBytes: number;
  maxArtifactBytes: number;
  allowSynthetic: boolean;
}): Promise<{
  pid: number | null;
  exitCode: number | null;
  timedOut: boolean;
  outputLimit: boolean;
  streamError: boolean;
  stdoutPath: string;
  stderrPath: string;
}> {
  const stdoutPath = join(input.executionRoot, 'control/doer-stdout.bin');
  const stderrPath = join(input.executionRoot, 'control/doer-stderr.bin');
  const stdout = await open(stdoutPath, 'wx', 0o600);
  const stderr = await open(stderrPath, 'wx', 0o600);
  let child: ChildProcess;
  try {
    child = spawn(
      process.execPath,
      ['--import', 'tsx', input.doerScript, input.planPath, input.executionRoot, input.nonce],
      {
        cwd: repositoryRoot,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ARGUS_RESEARCH_WATCHMAN_NONCE: input.nonce,
          NODE_NO_WARNINGS: '1',
          TMPDIR: join(input.executionRoot, 'worker-tmp'),
          ...(input.allowSynthetic ? { ARGUS_RESEARCH_TEST_MODE: '1' } : {}),
        },
      },
    );
  } catch {
    await Promise.all([stdout.close(), stderr.close()]);
    return { pid: null, exitCode: null, timedOut: false, outputLimit: false, streamError: true, stdoutPath, stderrPath };
  }

  let timedOut = false;
  let outputLimit = false;
  let streamError = false;
  let retainedBytes = 0;
  let escalation: Promise<void> | undefined;
  const terminate = (reason: 'timeout' | 'output-limit' | 'stream-error'): void => {
    if (reason === 'timeout') timedOut = true;
    else if (reason === 'output-limit') outputLimit = true;
    else streamError = true;
    if (escalation) return;
    killGroup(child, 'SIGTERM');
    // Keep escalation alive even if the group leader exits first. The doer's
    // cancellation bridge has time to stop its separately grouped inner runner.
    escalation = new Promise((resolveEscalation) => setTimeout(() => {
      killGroup(child, 'SIGKILL');
      resolveEscalation();
    }, 2_000));
  };
  const deadline = setTimeout(() => terminate('timeout'), input.timeoutMs);
  const consume = async (stream: NonNullable<ChildProcess['stdout']>, sink: typeof stdout): Promise<void> => {
    let fileBytes = 0;
    try {
      for await (const chunk of stream) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (outputLimit || streamError) continue;
        const allowed = Math.min(bytes.length, input.maxOutputBytes - retainedBytes, input.maxArtifactBytes - fileBytes);
        // Reserve before awaiting: stdout and stderr share one hard ceiling.
        retainedBytes += allowed;
        fileBytes += allowed;
        if (allowed < bytes.length) terminate('output-limit');
        let offset = 0;
        while (offset < allowed) {
          const written = await sink.write(bytes, offset, allowed - offset);
          if (written.bytesWritten === 0) throw new Error('stream-sink-short-write');
          offset += written.bytesWritten;
        }
      }
    } catch {
      terminate('stream-error');
    }
  };
  const sinks = Promise.all([consume(child.stdout!, stdout), consume(child.stderr!, stderr)]);
  const exitCode = await new Promise<number | null>((resolveExit) => {
    child.once('error', () => { streamError = true; });
    child.once('close', (code) => resolveExit(code));
  });
  clearTimeout(deadline);
  await sinks;
  await escalation;
  await Promise.all([stdout.close(), stderr.close()]);
  return { pid: child.pid ?? null, exitCode, timedOut, outputLimit, streamError, stdoutPath, stderrPath };
}

async function validateArtifacts(
  result: DoerResult,
  executionRoot: string,
  plan: ResearchWatchmanPlan,
  fixedArtifacts: ArtifactHandle[],
): Promise<ArtifactHandle[]> {
  const artifacts = [...fixedArtifacts];
  const seen = new Set(artifacts.map((item) => item.path));
  for (const claimed of result.artifacts) {
    if (seen.has(claimed.path)) throw new Error('artifact-duplicate');
    const observed = await artifactHandle(claimed.role, claimed.path, executionRoot, plan.limits.maxArtifactBytes);
    if (observed.sha256 !== claimed.sha256 || observed.bytes !== claimed.bytes) throw new Error('artifact-claim-drift');
    artifacts.push(observed);
    seen.add(observed.path);
  }
  if (artifacts.length > plan.limits.maxArtifacts) throw new Error('artifact-count-limit');
  if (artifacts.some((item) => item.bytes > plan.limits.maxArtifactBytes)) throw new Error('artifact-byte-limit');
  return artifacts;
}

export async function runResearchWatchman(
  planPath: string,
  options: ResearchWatchmanOptions = {},
): Promise<WatchmanSummary> {
  const started = Date.now();
  const parsed = ResearchWatchmanPlanSchema.safeParse(await readBoundedJson(planPath, MAX_PLAN_BYTES));
  if (!parsed.success) throw new Error('plan-invalid');
  const plan = parsed.data;
  if (plan.action.kind === 'synthetic-fixture' && options.allowSynthetic !== true) throw new Error('synthetic-fixture-disabled');

  const outputParent = await realpath(plan.outputParent);
  if (outputParent !== resolve(plan.outputParent)) throw new Error('output-parent-alias');
  const executionRoot = await mkdtemp(join(outputParent, `watchman-${plan.taskId}-`));
  await chmod(executionRoot, 0o700);
  for (const directory of ['control', 'worker-tmp', 'build', 'scratch', 'evidence']) {
    const path = join(executionRoot, directory);
    await mkdir(path, { mode: 0o700 });
    await chmod(path, 0o700);
  }

  const normalizedPlanPath = join(executionRoot, 'control/plan.json');
  await atomicJson(normalizedPlanPath, plan);
  const nodeExecutable = await realpath(process.execPath);
  const nodeExecutableSha256 = (await sha256File(nodeExecutable)).sha256;
  const doerScript = await realpath(options.doerScriptPath ?? defaultDoerScript);
  const pinnedRuntimePaths = options.doerScriptPath ? [doerScript, ...runtimePaths.slice(1)] : runtimePaths;
  const doerRuntimeBefore = await hashPinnedRuntimePaths(pinnedRuntimePaths);

  try {
    await preflight(plan, executionRoot);
  } catch {
    const summary: WatchmanSummary = {
      schemaVersion: 1,
      taskId: plan.taskId,
      status: 'rejected',
      diagnostic: 'preflight-rejected',
      executionRoot,
      watchmanPid: process.pid,
      doerPid: null,
      doerExitCode: null,
      durationMs: Date.now() - started,
      identitiesStable: false,
      nodeExecutableSha256,
      doerRuntimeSha256: doerRuntimeBefore,
      metrics: {},
      artifacts: [],
    };
    const validated = WatchmanSummarySchema.parse(summary);
    await atomicJson(join(executionRoot, 'control/watchman-summary.json'), validated);
    return validated;
  }

  const actionTimeout = plan.action.kind === 'sandbox' ? plan.action.timeoutMs + 30_000 : 30_000;
  const nonce = randomBytes(32).toString('hex');
  const processResult = await spawnDoer({
    planPath: normalizedPlanPath,
    executionRoot,
    doerScript,
    nonce,
    timeoutMs: actionTimeout,
    maxOutputBytes: plan.limits.maxDoerOutputBytes,
    maxArtifactBytes: plan.limits.maxArtifactBytes,
    allowSynthetic: options.allowSynthetic === true,
  });
  const fixedArtifacts: ArtifactHandle[] = await Promise.all([
    artifactHandle('stdout', processResult.stdoutPath, executionRoot, plan.limits.maxArtifactBytes),
    artifactHandle('stderr', processResult.stderrPath, executionRoot, plan.limits.maxArtifactBytes),
  ]);
  const rawOutputLimit = processResult.outputLimit ||
    fixedArtifacts.reduce((sum, item) => sum + item.bytes, 0) > plan.limits.maxDoerOutputBytes;
  const identitiesStable = await postflightStable(plan);
  const doerRuntimeAfter = await hashPinnedRuntimePaths(pinnedRuntimePaths).catch(() => '');

  let diagnostic: WatchmanSummary['diagnostic'] = 'complete';
  let status: WatchmanSummary['status'] = 'ok';
  let metrics: Record<string, number> = {};
  let artifacts: ArtifactHandle[] = fixedArtifacts;
  const doerResultPath = join(executionRoot, 'control/doer-result.json');
  const collectDoerResult = async (): Promise<DoerResult> => {
    const raw = await readBoundedJson(doerResultPath, Math.min(MAX_RESULT_BYTES, plan.limits.maxArtifactBytes));
    const parsedResult = DoerResultSchema.safeParse(raw);
    if (!parsedResult.success) throw new Error('doer-result-schema');
    const result = parsedResult.data;
    if (result.taskId !== plan.taskId || result.pid !== processResult.pid || result.pid === process.pid ||
      result.action !== plan.action.kind) throw new Error('doer-result-process-binding');
    const resultArtifact = await artifactHandle('doer-result', doerResultPath, executionRoot, plan.limits.maxArtifactBytes);
    const validatedArtifacts = await validateArtifacts(result, executionRoot, plan, [...fixedArtifacts, resultArtifact]);
    // Commit only after every handle passes: no partial claims survive a bad result.
    artifacts = validatedArtifacts;
    metrics = result.metrics;
    return result;
  };

  if (processResult.timedOut) {
    status = 'failed';
    diagnostic = 'doer-timeout';
  } else if (rawOutputLimit) {
    status = 'failed';
    diagnostic = 'doer-output-limit';
  } else if (processResult.streamError) {
    status = 'failed';
    diagnostic = 'doer-process-failed';
  } else if (doerRuntimeAfter !== doerRuntimeBefore) {
    status = 'rejected';
    diagnostic = 'runtime-drift';
  } else if (!identitiesStable) {
    status = 'rejected';
    diagnostic = 'postflight-drift';
  } else {
    try {
      const doerResult = await collectDoerResult();
      if (processResult.exitCode !== 0 || doerResult.status !== 'ok') {
        status = doerResult.status === 'rejected' ? 'rejected' : 'failed';
        diagnostic = 'action-failed';
      }
    } catch {
      status = processResult.pid === null ? 'failed' : 'rejected';
      diagnostic = processResult.pid === null ? 'doer-process-failed' : 'doer-result-invalid';
    }
  }

  if ((processResult.timedOut || rawOutputLimit || processResult.streamError) &&
    identitiesStable && doerRuntimeAfter === doerRuntimeBefore) {
    // Cooperative cancellation may finish an inner reducer before termination.
    // Preserve its bounded fresh accounting/evidence without changing the
    // supervisor's failure status or treating a worker's success claim as proof.
    await collectDoerResult().catch(() => undefined);
  }

  const summary: WatchmanSummary = {
    schemaVersion: 1,
    taskId: plan.taskId,
    status,
    diagnostic,
    executionRoot,
    watchmanPid: process.pid,
    doerPid: processResult.pid,
    doerExitCode: processResult.exitCode,
    durationMs: Date.now() - started,
    identitiesStable,
    nodeExecutableSha256,
    doerRuntimeSha256: doerRuntimeBefore,
    metrics,
    artifacts,
  };
  const validated = WatchmanSummarySchema.parse(summary);
  await atomicJson(join(executionRoot, 'control/watchman-summary.json'), validated);
  return validated;
}
