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
  stat,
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

async function artifactHandle(role: ArtifactHandle['role'], path: string, executionRoot: string): Promise<ArtifactHandle> {
  const requested = resolve(path);
  const canonical = await realpath(requested);
  if (canonical !== requested || !containedBy(canonical, executionRoot)) throw new Error('artifact-path-invalid');
  const info = await lstat(canonical);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error('artifact-not-regular');
  const digest = await sha256File(canonical);
  return { role, path: canonical, bytes: digest.bytes, sha256: digest.sha256 };
}

async function preflight(plan: ResearchWatchmanPlan, executionRoot: string): Promise<void> {
  const outputParent = await canonicalDirectoryIdentity(plan.outputParent);
  if (!containedBy(executionRoot, outputParent.path)) throw new Error('execution-root-outside-parent');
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
  allowSynthetic: boolean;
}): Promise<{
  pid: number | null;
  exitCode: number | null;
  timedOut: boolean;
  outputLimit: boolean;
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
        stdio: ['ignore', stdout.fd, stderr.fd],
        env: {
          ARGUS_RESEARCH_WATCHMAN_NONCE: input.nonce,
          NODE_NO_WARNINGS: '1',
          TMPDIR: join(input.executionRoot, 'scratch'),
          ...(input.allowSynthetic ? { ARGUS_RESEARCH_TEST_MODE: '1' } : {}),
        },
      },
    );
  } catch {
    await Promise.all([stdout.close(), stderr.close()]);
    return { pid: null, exitCode: null, timedOut: false, outputLimit: false, stdoutPath, stderrPath };
  }

  let timedOut = false;
  let outputLimit = false;
  let finished = false;
  const terminate = (reason: 'timeout' | 'output-limit'): void => {
    if (finished) return;
    if (reason === 'timeout') timedOut = true;
    else outputLimit = true;
    killGroup(child, 'SIGTERM');
    setTimeout(() => {
      if (!finished) killGroup(child, 'SIGKILL');
    }, 1_500).unref();
  };
  const deadline = setTimeout(() => terminate('timeout'), input.timeoutMs);
  const monitor = setInterval(() => {
    void Promise.all([stat(stdoutPath), stat(stderrPath)])
      .then(([out, err]) => {
        if (out.size + err.size > input.maxOutputBytes) terminate('output-limit');
      })
      .catch(() => terminate('output-limit'));
  }, 100);
  const exitCode = await new Promise<number | null>((resolveExit) => {
    child.once('error', () => resolveExit(null));
    child.once('exit', (code) => resolveExit(code));
  });
  finished = true;
  clearTimeout(deadline);
  clearInterval(monitor);
  await Promise.all([stdout.close(), stderr.close()]);
  return { pid: child.pid ?? null, exitCode, timedOut, outputLimit, stdoutPath, stderrPath };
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
    const observed = await artifactHandle(claimed.role, claimed.path, executionRoot);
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
  for (const directory of ['control', 'build', 'scratch', 'evidence']) {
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
    allowSynthetic: options.allowSynthetic === true,
  });
  const fixedArtifacts: ArtifactHandle[] = await Promise.all([
    artifactHandle('stdout', processResult.stdoutPath, executionRoot),
    artifactHandle('stderr', processResult.stderrPath, executionRoot),
  ]);
  const rawOutputLimit = processResult.outputLimit ||
    fixedArtifacts.reduce((sum, item) => sum + item.bytes, 0) > plan.limits.maxDoerOutputBytes;
  const identitiesStable = await postflightStable(plan);
  const doerRuntimeAfter = await hashPinnedRuntimePaths(pinnedRuntimePaths).catch(() => '');

  let diagnostic: WatchmanSummary['diagnostic'] = 'complete';
  let status: WatchmanSummary['status'] = 'ok';
  let metrics: Record<string, number> = {};
  let artifacts: ArtifactHandle[] = fixedArtifacts;
  let doerResult: DoerResult | undefined;
  const doerResultPath = join(executionRoot, 'control/doer-result.json');

  if (processResult.timedOut) {
    status = 'failed';
    diagnostic = 'doer-timeout';
  } else if (rawOutputLimit) {
    status = 'failed';
    diagnostic = 'doer-output-limit';
  } else if (doerRuntimeAfter !== doerRuntimeBefore) {
    status = 'rejected';
    diagnostic = 'runtime-drift';
  } else if (!identitiesStable) {
    status = 'rejected';
    diagnostic = 'postflight-drift';
  } else {
    try {
      const raw = await readBoundedJson(doerResultPath, MAX_RESULT_BYTES);
      const parsedResult = DoerResultSchema.safeParse(raw);
      if (!parsedResult.success) throw new Error('doer-result-schema');
      doerResult = parsedResult.data;
      if (doerResult.taskId !== plan.taskId || doerResult.pid !== processResult.pid || doerResult.pid === process.pid) {
        throw new Error('doer-result-process-binding');
      }
      const resultArtifact = await artifactHandle('doer-result', doerResultPath, executionRoot);
      artifacts = await validateArtifacts(doerResult, executionRoot, plan, [...fixedArtifacts, resultArtifact]);
      metrics = doerResult.metrics;
      if (processResult.exitCode !== 0 || doerResult.status !== 'ok') {
        status = doerResult.status === 'rejected' ? 'rejected' : 'failed';
        diagnostic = 'action-failed';
      }
    } catch {
      status = processResult.pid === null ? 'failed' : 'rejected';
      diagnostic = processResult.pid === null ? 'doer-process-failed' : 'doer-result-invalid';
    }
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
