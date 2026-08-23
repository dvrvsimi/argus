import { appendFile, lstat, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { validateProtocolEntry } from '../context/protocol-schema.js';
import { hashExecutionHarnessTree } from '../inspection/target-execution-manifest.js';
import { createMacTargetSandboxBackend } from '../inspection/target-sandbox.js';
import { sha256File, verifyPinnedRoot } from './watchman-identity.js';
import {
  DoerResultSchema,
  ResearchWatchmanPlanSchema,
  type ArtifactHandle,
  type DoerResult,
  type ResearchWatchmanPlan,
} from './watchman-schema.js';

const ALLOWED_SANDBOX_ENV = new Set([
  'FOUNDRY_OFFLINE',
  'FOUNDRY_AUTO_DETECT_SOLC',
  'FOUNDRY_SOLC',
  'FOUNDRY_OUT',
  'FOUNDRY_CACHE_PATH',
  'FOUNDRY_BUILD_INFO_PATH',
]);

const moduleDir = dirname(fileURLToPath(import.meta.url));
const protocolsRoot = resolve(moduleDir, '../knowledge/protocols');

function containedBy(path: string, root: string): boolean {
  return path === root || path.startsWith(`${root}${sep}`);
}

async function artifact(role: ArtifactHandle['role'], path: string): Promise<ArtifactHandle> {
  const canonical = await realpath(path);
  const info = await lstat(canonical);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error('artifact-not-regular');
  const digest = await sha256File(canonical);
  return { role, path: canonical, bytes: digest.bytes, sha256: digest.sha256 };
}

function expandTemplate(value: string, roots: Record<string, string>): string {
  const expanded = value.replace(/\{(TARGET_ROOT|HARNESS_ROOT|BUILD_ROOT|SCRATCH_ROOT|EVIDENCE_ROOT)\}/gu, (_match, name: string) => roots[name] ?? '');
  if (/\{[A-Z_]+\}/u.test(expanded)) throw new Error('unknown-path-placeholder');
  return expanded;
}

async function profileValidation(plan: ResearchWatchmanPlan): Promise<DoerResult> {
  if (plan.action.kind !== 'profile-validation') throw new Error('action-kind-mismatch');
  const canonicalProtocolsRoot = await realpath(protocolsRoot);
  let valid = 0;
  let invalid = 0;
  for (const requested of plan.action.profilePaths) {
    const path = await realpath(requested);
    if (!containedBy(path, canonicalProtocolsRoot)) throw new Error('profile-path-outside-registry');
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink() || info.size > 2 * 1024 * 1024) throw new Error('profile-file-invalid');
    try {
      const parsed = JSON.parse(await readFile(path, 'utf8')) as unknown;
      if (validateProtocolEntry(parsed, path).ok) valid += 1;
      else invalid += 1;
    } catch {
      invalid += 1;
    }
  }
  return {
    schemaVersion: 1,
    taskId: plan.taskId,
    pid: process.pid,
    action: 'profile-validation',
    status: invalid === 0 ? 'ok' : 'failed',
    diagnostic: invalid === 0 ? 'complete' : 'profile-invalid',
    exitCode: invalid === 0 ? 0 : 1,
    metrics: { profiles: plan.action.profilePaths.length, valid, invalid },
    artifacts: [],
  };
}

async function sandboxAction(plan: ResearchWatchmanPlan, executionRoot: string): Promise<DoerResult> {
  if (plan.action.kind !== 'sandbox' || !plan.targetIdentity || !plan.harnessIdentity) throw new Error('sandbox-plan-incomplete');
  const action = plan.action;
  const targetBefore = await verifyPinnedRoot(plan.targetIdentity);
  const harnessRoot = await realpath(plan.harnessIdentity.root);
  const harnessBefore = await hashExecutionHarnessTree(harnessRoot, targetBefore.root);
  if (harnessBefore !== plan.harnessIdentity.expectedSha256) throw new Error('harness-identity-preflight');

  const pins = await Promise.all(action.allowedExecutables.map(async (pin) => {
    const path = await realpath(pin.path);
    const digest = await sha256File(path);
    if (digest.sha256 !== pin.sha256) throw new Error('executable-pin-drift');
    return { path, sha256: digest.sha256 };
  }));
  const command = await realpath(action.command.path);
  if (!pins.some((pin) => pin.path === command && pin.sha256 === action.command.sha256)) {
    throw new Error('command-not-in-toolchain');
  }
  const backend = await createMacTargetSandboxBackend({
    allowedExecutables: { foundry: pins.map((pin) => pin.path) },
  });
  if (!backend) {
    return {
      schemaVersion: 1,
      taskId: plan.taskId,
      pid: process.pid,
      action: 'sandbox',
      status: 'rejected',
      diagnostic: 'sandbox-unavailable',
      exitCode: null,
      metrics: {},
      artifacts: [],
      sandboxDiagnostic: 'sandbox-unavailable',
    };
  }

  const roots = {
    TARGET_ROOT: targetBefore.root,
    HARNESS_ROOT: harnessRoot,
    BUILD_ROOT: await realpath(join(executionRoot, 'build')),
    SCRATCH_ROOT: await realpath(join(executionRoot, 'scratch')),
    EVIDENCE_ROOT: await realpath(join(executionRoot, 'evidence')),
  };
  const envEntries = Object.entries(action.env ?? {});
  if (envEntries.some(([name]) => !ALLOWED_SANDBOX_ENV.has(name))) throw new Error('sandbox-env-not-allowed');
  const env = Object.fromEntries(envEntries.map(([name, value]) => [name, expandTemplate(value, roots)]));
  const args = action.args.map((arg) => expandTemplate(arg, roots));
  const result = await backend.run({
    runner: 'foundry',
    command,
    args,
    targetRoot: roots.TARGET_ROOT,
    harnessRoot: roots.HARNESS_ROOT,
    buildRoot: roots.BUILD_ROOT,
    scratchRoot: roots.SCRATCH_ROOT,
    evidenceRoot: roots.EVIDENCE_ROOT,
    cwd: action.cwdRole === 'harness' ? roots.HARNESS_ROOT : roots.SCRATCH_ROOT,
    env,
    timeoutMs: action.timeoutMs,
    targetIdentity: {
      expectedSha256: plan.targetIdentity.expectedSha256,
      verifySha256: async () => (await verifyPinnedRoot(plan.targetIdentity!)).sha256,
    },
    harnessIdentity: {
      expectedSha256: plan.harnessIdentity.expectedSha256,
      verifySha256: () => hashExecutionHarnessTree(roots.HARNESS_ROOT, roots.TARGET_ROOT),
    },
  });

  const artifacts: ArtifactHandle[] = [];
  for (const evidence of result.evidence) artifacts.push(await artifact('sandbox-evidence', evidence.path));
  for (const output of action.outputFiles ?? []) {
    const requested = resolve(executionRoot, output);
    if (!containedBy(requested, executionRoot)) throw new Error('declared-output-escape');
    artifacts.push(await artifact('declared-output', requested));
  }
  const succeeded = result.status === 'ok' && result.code === 0 && result.diagnostic === 'complete';
  const completeAttestation = result.executableSha256.length === 64 &&
    result.profileSha256.length === 64 &&
    result.invocationSha256.length === 64 &&
    result.environmentSha256.length === 64 &&
    result.toolchainManifest.length > 0;
  return {
    schemaVersion: 1,
    taskId: plan.taskId,
    pid: process.pid,
    action: 'sandbox',
    status: succeeded ? 'ok' : 'failed',
    diagnostic: succeeded ? 'complete' : 'sandbox-failed',
    exitCode: result.code,
    targetIdentity: {
      expectedSha256: plan.targetIdentity.expectedSha256,
      beforeSha256: result.targetHashBefore,
      afterSha256: result.targetHashAfter,
    },
    sandboxDiagnostic: result.diagnostic,
    harnessIdentity: {
      expectedSha256: plan.harnessIdentity.expectedSha256,
      beforeSha256: result.harnessHashBefore,
      afterSha256: result.harnessHashAfter,
    },
    metrics: {
      stdoutBytes: result.stdoutBytes,
      stderrBytes: result.stderrBytes,
      evidenceItems: result.evidence.length,
    },
    artifacts,
    sandbox: completeAttestation ? {
      diagnostic: result.diagnostic,
      executableSha256: result.executableSha256,
      profileSha256: result.profileSha256,
      invocationSha256: result.invocationSha256,
      environmentSha256: result.environmentSha256,
      toolchainManifest: result.toolchainManifest.map(({ path, sha256 }) => ({ path, sha256 })),
    } : undefined,
  };
}

async function syntheticFixture(plan: ResearchWatchmanPlan): Promise<DoerResult | undefined> {
  if (plan.action.kind !== 'synthetic-fixture') throw new Error('action-kind-mismatch');
  if (process.env.ARGUS_RESEARCH_TEST_MODE !== '1') throw new Error('synthetic-fixture-disabled');
  if (plan.action.stdoutSentinel) process.stdout.write(plan.action.stdoutSentinel);
  if (plan.action.stderrSentinel) process.stderr.write(plan.action.stderrSentinel);
  if (plan.action.mutateRelativeTargetFile) {
    if (!plan.targetIdentity) throw new Error('fixture-target-required');
    const target = await realpath(plan.targetIdentity.root);
    const path = resolve(target, plan.action.mutateRelativeTargetFile);
    if (!containedBy(path, target)) throw new Error('fixture-mutation-escape');
    await appendFile(path, '\nfixture-drift', 'utf8');
  }
  if (plan.action.resultMode === 'missing') return undefined;
  if (plan.action.resultMode === 'malformed') {
    return {} as DoerResult;
  }
  return {
    schemaVersion: 1,
    taskId: plan.taskId,
    pid: process.pid,
    action: 'synthetic-fixture',
    status: 'ok',
    diagnostic: 'fixture-complete',
    exitCode: 0,
    metrics: {
      fixture: 1,
      ambientEnvHits: (plan.action.probeEnvNames ?? []).filter((name) => process.env[name] !== undefined).length,
    },
    artifacts: [],
  };
}

async function writeResult(executionRoot: string, result: DoerResult): Promise<void> {
  const path = join(executionRoot, 'control/doer-result.json');
  const temporary = `${path}.tmp`;
  await writeFile(temporary, `${JSON.stringify(result)}\n`, { mode: 0o600 });
  await rename(temporary, path);
}

export async function executeResearchDoer(
  planPath: string,
  executionRoot: string,
  nonce: string,
): Promise<{
  exitCode: number;
  stage: 'nonce-rejected' | 'plan-rejected' | 'result-rejected' | 'result-written' | 'result-missing' | 'rejection-written' | 'rejection-write-failed';
  schemaIssues?: string[];
}> {
  if (nonce.length < 32 || process.env.ARGUS_RESEARCH_WATCHMAN_NONCE !== nonce) {
    return { exitCode: 2, stage: 'nonce-rejected' };
  }
  let rawPlan: unknown;
  try {
    rawPlan = JSON.parse(await readFile(planPath, 'utf8')) as unknown;
  } catch {
    return { exitCode: 2, stage: 'plan-rejected' };
  }
  const parsed = ResearchWatchmanPlanSchema.safeParse(rawPlan);
  if (!parsed.success) return { exitCode: 2, stage: 'plan-rejected' };
  const plan = parsed.data;
  let result: DoerResult | undefined;
  try {
    if (plan.action.kind === 'profile-validation') result = await profileValidation(plan);
    else if (plan.action.kind === 'sandbox') result = await sandboxAction(plan, executionRoot);
    else result = await syntheticFixture(plan);
    if (!result) return { exitCode: 0, stage: 'result-missing' };
    if (plan.action.kind !== 'synthetic-fixture' || plan.action.resultMode !== 'malformed') {
      const validated = DoerResultSchema.safeParse(result);
      if (!validated.success) {
        return {
          exitCode: 2,
          stage: 'result-rejected',
          schemaIssues: validated.error.issues.slice(0, 16).map((issue) => `${issue.path.join('.')}:${issue.code}`),
        };
      }
      result = validated.data;
    }
    await writeResult(executionRoot, result);
    return { exitCode: result.status === 'ok' ? 0 : 1, stage: 'result-written' };
  } catch {
    const rejected: DoerResult = {
      schemaVersion: 1,
      taskId: plan.taskId,
      pid: process.pid,
      action: plan.action.kind,
      status: 'rejected',
      diagnostic: plan.action.kind === 'sandbox' ? 'identity-preflight' : 'output-invalid',
      exitCode: null,
      metrics: {},
      artifacts: [],
      ...(plan.action.kind === 'sandbox' ? { sandboxDiagnostic: 'identity-preflight' as const } : {}),
    };
    const written = await writeResult(executionRoot, rejected).then(() => true).catch(() => false);
    return { exitCode: 2, stage: written ? 'rejection-written' : 'rejection-write-failed' };
  }
}
