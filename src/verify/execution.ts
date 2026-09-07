import { basename, join } from 'node:path';
import type { ChainType, FileContent, Framework } from '../types/index.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import { planInvariantProbes, type InvariantProbePlan } from '../invariants/probe-planner.js';
import { hasExplicitVerdictBinding } from '../invariants/probe-binding.js';
import { envNonNegativeInt, envPositiveInt } from '../utils/env.js';
import { foundryInvocationConfigError } from '../utils/foundry-config-guard.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';
import { throwIfAuditCancelled } from '../runtime/cancellation.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type {
  TargetIdentityBinding,
  TargetSandboxResult,
} from '../inspection/target-sandbox.js';

export interface SandboxExecutionBinding {
  expectedTargetSha256: string;
  targetHashBefore: string;
  targetHashAfter: string;
  expectedHarnessSha256: string;
  harnessHashBefore: string;
  harnessHashAfter: string;
  executableSha256: string;
  invocationSha256: string;
  environmentSha256: string;
  profileSha256: string;
  expectedToolchain: ReadonlyArray<{ path: string; sha256: string }>;
  rootManifest: TargetSandboxResult['rootManifest'];
  toolchainManifest: TargetSandboxResult['toolchainManifest'];
  profileDependencyManifest: TargetSandboxResult['profileDependencyManifest'];
  evidence: TargetSandboxResult['evidence'];
  diagnostic: TargetSandboxResult['diagnostic'];
}

export interface ExecutionProbeResult {
  tool: 'forge' | 'cargo' | 'anchor' | 'npm' | 'npx' | 'command' | 'none';
  command: string[];
  status: 'passed' | 'failed' | 'skipped' | 'timeout' | 'tool-missing';
  failureKind?: ProbeFailureKind;
  durationMs: number;
  stdout: string;
  stderr: string;
  reason?: string;
  sandboxBinding?: SandboxExecutionBinding;
}

export type ProbeFailureKind =
  | 'none'
  | 'no-test-work'
  | 'proof-failure'
  | 'compile-error'
  | 'setup-error'
  | 'dependency-error'
  | 'timeout'
  | 'tool-missing'
  | 'unknown-failure';

export interface InvariantExecutionProbeResult extends ExecutionProbeResult {
  name: string;
  reason: string;
  targetIds: string[];
  plan: InvariantProbePlan;
  verification: InvariantProbeVerification;
}

export interface InvariantProbeVerification {
  proofCapable: boolean;
  identityVerified: boolean;
  observedTests: string[];
  observedAssertions: string[];
  verdict: 'claim-supported' | 'diagnostic' | 'identity-mismatch';
  reason: string;
}

export interface RunInvariantExecutionProbeOptions {
  framework?: Framework | string | null;
  files?: FileContent[];
  allRepoFiles?: string[];
  /** Execute code/config from the target repository. Off by default for untrusted clones. */
  allowTargetExecution?: boolean;
  /** Audit-scoped execution context (roadmap §3.1); probes run with per-audit home/scratch. */
  executionContext?: TargetExecutionContext;
  sandboxHarness?: SandboxExecutionHarness;
  accessPolicy?: RepositoryAccessPolicy | null;
  signal?: AbortSignal;
}

export interface SandboxExecutionHarness {
  targetRoot: string;
  targetIdentity: TargetIdentityBinding;
  /** Independently Argus-authored immutable harness; never a copied target build tree. */
  harnessRoot: string;
  harnessIdentity: TargetIdentityBinding;
  foundry: {
    forgePath: string;
    forgeSha256: string;
    compilerPath: string;
    compilerSha256: string;
  };
  /** Content-free inventory of regular files sealed inside the harness. */
  harnessFiles?: readonly string[];
  /** Solidity contract names parsed from sealed, regular harness sources. */
  foundryTestContracts?: readonly string[];
  /** Must return new, empty, mutually disjoint roots for every physical call. */
  createRunRoots(): Promise<{
    buildRoot: string;
    scratchRoot: string;
    evidenceRoot: string;
  }>;
}

export interface InvariantExecutionProbeRun {
  plans: InvariantProbePlan[];
  /** Plans admitted by the sealed-harness boundary for this exact run. */
  admittedPlanIds: string[];
  results: InvariantExecutionProbeResult[];
  executionSkippedReason?: string;
}

const DEFAULT_MAX_INVARIANT_PROBES = 8;

const PROBE_RISK_TERMS: Array<[RegExp, number]> = [
  [/\b(drain|theft|steal|loss|lost|under[- ]?backed|unbacked|insolv\w*|over[- ]?credit\w*)\b/i, 45],
  [/\b(conservation|solvency|liquidat\w*|commingled|settlement|debt|deficit)\b/i, 35],
  [/\b(unauthori[sz]ed|bypass|permission|access control|privilege|owner|admin|governance)\b/i, 30],
  [/\b(oracle|stale|fresh\w*|root|proof|merkle|checkpoint|snapshot|round)\b/i, 28],
  [/\b(double|duplicate|replay|re[- ]?enter|reentr\w*|race|front[- ]?run)\b/i, 28],
  [/\b(withdraw\w*|claim\w*|redeem\w*|transfer\w*|mint\w*|burn\w*)\b/i, 24],
  [/\b(migration|migrate|upgrade|initiali[sz]e|storage|proxy)\b/i, 22],
  [/\b(overflow|underflow|rounding|precision|truncat\w*|dust|deviation)\b/i, 18],
  [/\b(accounting|balance|reward|fee|earnings|share|supply|asset)\b/i, 15],
];

function truncate(text: string, max = 8_000): string {
  return text.length <= max ? text : `${text.slice(0, max)}\n[truncated ${text.length - max} chars]`;
}

function targetExecutionAllowed(explicit?: boolean): boolean {
  return explicit === true;
}

function probeText(plan: InvariantProbePlan): string {
  return [
    plan.id,
    plan.kind,
    plan.runner,
    plan.reason,
    plan.source,
    plan.targetIds.join(' '),
    plan.command.join(' '),
    plan.recipe?.id ?? '',
    plan.recipe?.title ?? '',
    plan.recipe?.invariantKeywords.join(' ') ?? '',
    plan.recipe?.breakSignals.join(' ') ?? '',
    plan.recipe?.assertions.join(' ') ?? '',
  ].join(' ');
}

function scoreInvariantProbePlan(plan: InvariantProbePlan): number {
  let score = plan.confidence * 100;

  if (plan.source === 'profile') score += 12;
  if (plan.kind === 'profile-provided') score += 8;
  if (plan.kind === 'existing-test') score += 4;
  if (plan.executable && plan.command.length > 0) score += 10;

  const text = probeText(plan);
  for (const [pattern, weight] of PROBE_RISK_TERMS) {
    if (pattern.test(text)) score += weight;
  }

  return score;
}

export function selectExecutableInvariantProbePlans(
  plans: InvariantProbePlan[],
  maxProbes: number,
): InvariantProbePlan[] {
  if (maxProbes <= 0) return [];
  return plans
    .map((plan, index) => ({ plan, index, score: scoreInvariantProbePlan(plan) }))
    .filter((item) =>
      item.plan.executable &&
      item.plan.artifactKind === 'executable-test' &&
      item.plan.command.length > 0,
    )
    .sort((a, b) =>
      b.score - a.score ||
      b.plan.confidence - a.plan.confidence ||
      a.index - b.index,
    )
    .slice(0, maxProbes)
    .map((item) => item.plan);
}

function planExistsInSealedHarness(
  plan: InvariantProbePlan,
  harness: SandboxExecutionHarness,
): boolean {
  if (plan.runner !== 'foundry' || plan.command[0] !== 'forge' || plan.command[1] !== 'test') {
    return false;
  }
  const matchPath = plan.command.indexOf('--match-path');
  if (matchPath >= 0) {
    const selectedPath = plan.command[matchPath + 1]?.replace(/^\.\//u, '');
    return Boolean(selectedPath) && (harness.harnessFiles ?? []).includes(selectedPath!);
  }
  const matchContract = plan.command.indexOf('--match-contract');
  if (matchContract >= 0) {
    const selectedContract = plan.command[matchContract + 1];
    return Boolean(selectedContract) &&
      (harness.foundryTestContracts ?? []).includes(selectedContract!);
  }
  // Broad `forge test` commands are not claim-bound invariant probes.
  return false;
}

const CONTROLLED_FOUNDRY_OPTIONS = new Set([
  '--offline', '--root', '--out', '--cache-path', '--use', '--json', '--md',
]);

function skippedBoundExecution(reason: string, command: string[] = []): ExecutionProbeResult {
  return {
    tool: command.length > 0 ? 'forge' : 'none', command, status: 'skipped', failureKind: 'none',
    durationMs: 0, stdout: '', stderr: '', reason,
  };
}

function sandboxBindingFromResult(result: TargetSandboxResult, harness: SandboxExecutionHarness): SandboxExecutionBinding {
  return {
    expectedTargetSha256: harness.targetIdentity.expectedSha256,
    targetHashBefore: result.targetHashBefore,
    targetHashAfter: result.targetHashAfter,
    expectedHarnessSha256: harness.harnessIdentity.expectedSha256,
    harnessHashBefore: result.harnessHashBefore,
    harnessHashAfter: result.harnessHashAfter,
    executableSha256: result.executableSha256,
    invocationSha256: result.invocationSha256,
    environmentSha256: result.environmentSha256,
    profileSha256: result.profileSha256,
    expectedToolchain: [
      { path: harness.foundry.forgePath, sha256: harness.foundry.forgeSha256 },
      { path: harness.foundry.compilerPath, sha256: harness.foundry.compilerSha256 },
    ],
    rootManifest: result.rootManifest,
    toolchainManifest: result.toolchainManifest,
    profileDependencyManifest: result.profileDependencyManifest,
    evidence: result.evidence,
    diagnostic: result.diagnostic,
  };
}

const SHA256_HEX = /^[a-f0-9]{64}$/u;

export function isProofGradeSandboxBinding(binding: SandboxExecutionBinding | undefined): binding is SandboxExecutionBinding {
  if (!binding) return false;
  if (
    !SHA256_HEX.test(binding.expectedTargetSha256) ||
    binding.targetHashBefore !== binding.expectedTargetSha256 || binding.targetHashAfter !== binding.expectedTargetSha256 ||
    !SHA256_HEX.test(binding.expectedHarnessSha256) ||
    binding.harnessHashBefore !== binding.expectedHarnessSha256 || binding.harnessHashAfter !== binding.expectedHarnessSha256 ||
    ![binding.executableSha256, binding.invocationSha256, binding.environmentSha256, binding.profileSha256].every((hash) => SHA256_HEX.test(hash))
  ) return false;
  if (!['complete', 'sandbox-process-failed'].includes(binding.diagnostic)) return false;
  const roles = new Set(binding.rootManifest.map((entry) => entry.role));
  if (
    binding.rootManifest.length !== 5 || roles.size !== 5 ||
    !['target', 'harness', 'build', 'scratch', 'evidence'].every((role) => roles.has(role as SandboxExecutionBinding['rootManifest'][number]['role'])) ||
    new Set(binding.rootManifest.map((entry) => entry.path)).size !== binding.rootManifest.length ||
    !binding.rootManifest.every((entry) => entry.path.startsWith('/') && Number.isInteger(entry.dev) && entry.dev > 0 && Number.isInteger(entry.ino) && entry.ino > 0)
  ) return false;
  // macOS may expose APFS/system-volume inode values above Number.MAX_SAFE_INTEGER.
  // The path and file hash remain the authoritative file identity; dev/ino are
  // additional same-process drift signals and only need to be positive integers.
  const identitiesValid = (entries: ReadonlyArray<{ sha256: string; dev: number; ino: number }>): boolean =>
    entries.length > 0 && entries.every((entry) => SHA256_HEX.test(entry.sha256) &&
      Number.isInteger(entry.dev) && entry.dev > 0 && Number.isInteger(entry.ino) && entry.ino > 0);
  if (
    binding.expectedToolchain.length !== 2 ||
    !binding.expectedToolchain.every((expected) => SHA256_HEX.test(expected.sha256) &&
      binding.toolchainManifest.some((actual) => actual.path === expected.path && actual.sha256 === expected.sha256)) ||
    binding.toolchainManifest.length < 2 || !identitiesValid(binding.toolchainManifest) || !identitiesValid(binding.profileDependencyManifest)
  ) return false;
  return binding.evidence.length > 0 && binding.evidence.every((item) => SHA256_HEX.test(item.sha256) && item.bytes > 0);
}

async function runBoundFoundry(
  requestedArgs: string[],
  timeoutMs: number,
  executionContext: TargetExecutionContext,
  harness: SandboxExecutionHarness,
  signal?: AbortSignal,
): Promise<ExecutionProbeResult> {
  throwIfAuditCancelled(signal);
  if (!executionContext.sandboxAvailable) {
    return skippedBoundExecution('sandbox backend unavailable; refusing a direct target-process fallback');
  }
  if (requestedArgs.length === 0 || !['build', 'test'].includes(requestedArgs[0] ?? '')) {
    return skippedBoundExecution('only bound Foundry build/test invocations are supported');
  }
  if (requestedArgs.some((arg) => CONTROLLED_FOUNDRY_OPTIONS.has(arg.split('=', 1)[0] ?? arg))) {
    return skippedBoundExecution('probe attempted to override a sandbox-controlled Foundry path or offline option');
  }

  const roots = await harness.createRunRoots();
  const args = [
    ...requestedArgs,
    ...(requestedArgs[0] === 'test' ? ['--json'] : []),
    '--offline',
    '--root', harness.harnessRoot,
    '--out', join(roots.buildRoot, 'out'),
    '--cache-path', join(roots.buildRoot, 'cache'),
    '--use', harness.foundry.compilerPath,
  ];
  const configError = foundryInvocationConfigError(harness.harnessRoot, args);
  if (configError) return skippedBoundExecution(configError, [harness.foundry.forgePath, ...args]);

  const result = await executionContext.run({
    runner: 'foundry', command: harness.foundry.forgePath, args,
    targetRoot: harness.targetRoot, harnessRoot: harness.harnessRoot,
    buildRoot: roots.buildRoot, scratchRoot: roots.scratchRoot, evidenceRoot: roots.evidenceRoot,
    cwd: harness.harnessRoot, timeoutMs,
    targetIdentity: harness.targetIdentity, harnessIdentity: harness.harnessIdentity,
    signal,
  });
  throwIfAuditCancelled(signal);
  const redact = (text: string): string => executionContext.redact(text);
  const output = {
    tool: 'forge' as const,
    command: [harness.foundry.forgePath, ...args],
    durationMs: result.durationMs,
    // Preserve the bounded sandbox capture until structured test reduction.
    // Truncating JSON here can discard the verdict or make a complete result invalid.
    stdout: redact(requestedArgs[0] === 'test' ? result.stdout : truncate(result.stdout)),
    stderr: redact(truncate(result.stderr)),
    sandboxBinding: sandboxBindingFromResult(result, harness),
  };
  if (result.status === 'ok') {
    const failureKind = requestedArgs[0] === 'test'
      ? classifyProbeFailure({ ...output, status: 'passed' })
      : 'none';
    if (failureKind === 'no-test-work') {
      return {
        ...output,
        status: 'failed',
        failureKind,
        reason: 'sandboxed Foundry invocation selected no tests; no invariant work executed',
      };
    }
    return { ...output, status: 'passed', failureKind: 'none' };
  }
  if (result.status === 'timeout' || result.status === 'startup-timeout') {
    return { ...output, status: 'timeout', failureKind: 'timeout', reason: 'sandboxed Foundry invocation timed out' };
  }
  const failed = {
    ...output,
    status: 'failed' as const,
    reason: redact(result.error ?? `sandboxed Foundry invocation failed (${result.diagnostic})`),
  };
  return { ...failed, failureKind: classifyProbeFailure(failed) };
}

export function classifyProbeFailure(result: Pick<ExecutionProbeResult, 'status' | 'stdout' | 'stderr' | 'reason'>): ProbeFailureKind {
  const output = [result.stdout, result.stderr, result.reason].filter(Boolean).join('\n').toLowerCase();
  // Forge exits zero when a filter selects no tests. That is successful
  // process execution but zero verification work, so it must never be
  // represented as a passing probe.
  if (/\bno tests found(?: in project)?!?\b/i.test(output)) return 'no-test-work';
  const tests = parseForgeTestResults(result.stdout);
  if (tests?.length === 0) return 'no-test-work';
  if (result.status === 'passed' || result.status === 'skipped') return 'none';
  if (result.status === 'timeout') return 'timeout';
  if (result.status === 'tool-missing') return 'tool-missing';
  if (tests?.some((test) => test.status === 'Failure')) return 'proof-failure';

  if (/\b(cannot find module|module not found|enoent|not found on path|missing dependency|failed to resolve|could not resolve|package .* not found|no such file or directory)\b/i.test(output)) {
    return 'dependency-error';
  }
  if (/\b(error:|compilation failed|compiler run failed|compileerror|syntaxerror|parsererror|typeerror|undeclared identifier|permission denied)\b/i.test(output)) {
    return 'compile-error';
  }
  if (/\b(before each|beforeall|setup failed|fixture|deployment failed|failed to deploy|rpc error|fork url|invalid sender|insufficient funds for gas)\b/i.test(output)) {
    return 'setup-error';
  }
  if (/\b(assertion failed|panic: assertion|invariant (violation|failed)|property (failed|falsified)|counterexample|fuzz.*fail|test result: failed|failures:|failing tests|revert reason|expected .* got)\b/i.test(output)) {
    return 'proof-failure';
  }
  return 'unknown-failure';
}

function outputContainsIdentity(output: string, identity: string): boolean {
  const normalizedIdentity = identity.trim().replace(/\s+/gu, ' ');
  if (!normalizedIdentity) return false;
  const normalizedOutput = output.replace(/\s+/gu, ' ');
  let offset = normalizedOutput.indexOf(normalizedIdentity);
  while (offset >= 0) {
    const before = offset > 0 ? normalizedOutput[offset - 1] : '';
    const afterIndex = offset + normalizedIdentity.length;
    const after = afterIndex < normalizedOutput.length ? normalizedOutput[afterIndex] : '';
    const needsLeadingBoundary = /^[A-Za-z0-9_]/u.test(normalizedIdentity);
    const needsTrailingBoundary = /[A-Za-z0-9_]$/u.test(normalizedIdentity);
    if (
      (!needsLeadingBoundary || !/[A-Za-z0-9_]/u.test(before)) &&
      (!needsTrailingBoundary || !/[A-Za-z0-9_]/u.test(after))
    ) return true;
    offset = normalizedOutput.indexOf(normalizedIdentity, offset + 1);
  }
  return false;
}

interface ForgeTestResult {
  suite: string;
  signature: string;
  status: 'Success' | 'Failure' | 'Skipped';
  reason: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Parse the complete Forge --json suite map, never console logs or repaired JSON.
 * Wire contract: foundry-rs/foundry@4072e487, crates/forge/src/result.rs.
 */
function parseForgeTestResults(stdout: string): ForgeTestResult[] | null {
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return null; }
  if (!isRecord(parsed)) return null;
  const tests: ForgeTestResult[] = [];
  for (const [suite, value] of Object.entries(parsed)) {
    if (!isRecord(value) || !isRecord(value.test_results)) return null;
    for (const [signature, result] of Object.entries(value.test_results)) {
      if (!isRecord(result) ||
        typeof result.status !== 'string' ||
        !['Success', 'Failure', 'Skipped'].includes(result.status) ||
        (result.reason !== null && typeof result.reason !== 'string') ||
        !/^[A-Za-z_$][\w$]*\([^\r\n]*\)$/u.test(signature)) return null;
      tests.push({ suite, signature, status: result.status as ForgeTestResult['status'], reason: result.reason });
    }
  }
  return tests;
}

function matchesForgeTest(test: ForgeTestResult, expected: string): boolean {
  const identity = expected.trim();
  const bare = test.signature.slice(0, test.signature.indexOf('('));
  return [test.signature, bare, `${test.suite}:${test.signature}`, `${test.suite}:${bare}`].includes(identity);
}

/**
 * Convert process output into a proof signal only when the plan declared a
 * verdict-capable contract and the runner output identifies both the expected
 * test and assertion. Exit status and generic failure prose are diagnostics,
 * never sufficient proof on their own.
 */
export function verifyInvariantProbeExecution(
  plan: InvariantProbePlan,
  result: ExecutionProbeResult,
): InvariantProbeVerification {
  const tests = result.tool === 'forge' ? parseForgeTestResults(result.stdout) : null;
  const observedTests = plan.binding.expectedTests.filter((identity) =>
    tests?.some((test) => matchesForgeTest(test, identity)));
  const matchedFailures = (tests ?? []).filter((test) => test.status === 'Failure' &&
    plan.binding.expectedTests.some((identity) => matchesForgeTest(test, identity)));
  // Only the failing expected test's failure reason identifies its assertion.
  // Logs, successful tests and other suites cannot contribute proof identities.
  const observedAssertions = plan.binding.assertionIds.filter((identity) =>
    matchedFailures.some((test) => outputContainsIdentity(test.reason ?? '', identity)));
  const proofCapable =
    plan.executable &&
    plan.artifactKind === 'executable-test' &&
    plan.binding.polarity === 'failure-proves-violation' &&
    plan.binding.expectedTests.length > 0 &&
    plan.binding.assertionIds.length > 0 &&
    hasExplicitVerdictBinding(plan.binding);

  if (!proofCapable) {
    return {
      proofCapable: false,
      identityVerified: false,
      observedTests,
      observedAssertions,
      verdict: 'diagnostic',
      reason: 'probe plan is diagnostic-only or lacks an explicit target/test/assertion proof contract',
    };
  }

  const identityVerified = observedTests.length > 0 && observedAssertions.length > 0;
  if (!identityVerified) {
    return {
      proofCapable: true,
      identityVerified: false,
      observedTests,
      observedAssertions,
      verdict: result.status === 'failed' ? 'identity-mismatch' : 'diagnostic',
      reason: 'structured runner output did not associate an expected failing test with its declared assertion',
    };
  }

  const failureKind = result.failureKind ?? classifyProbeFailure(result);
  if (result.status === 'failed' && failureKind === 'proof-failure') {
    return {
      proofCapable: true,
      identityVerified: true,
      observedTests,
      observedAssertions,
      verdict: 'claim-supported',
      reason: 'explicitly bound test failed at an explicitly identified invariant assertion',
    };
  }

  return {
    proofCapable: true,
    identityVerified: true,
    observedTests,
    observedAssertions,
    verdict: 'diagnostic',
    reason: result.status === 'passed'
      ? 'bound test passed; a passing regression is not an exhaustive counterexample'
      : `bound probe produced non-proof failure kind ${failureKind}`,
  };
}

export async function runInvariantExecutionProbes(
  repoPath: string,
  chain: ChainType,
  targets: InvariantTarget[],
  protocolMatch?: ProtocolMatch | null,
  options: RunInvariantExecutionProbeOptions = {},
): Promise<InvariantExecutionProbeRun> {
  const maxProbes = envNonNegativeInt('ARGUS_MAX_INVARIANT_PROBES') ?? DEFAULT_MAX_INVARIANT_PROBES;
  const plans = planInvariantProbes({
    repoPath,
    chain,
    framework: options.framework,
    files: options.files,
    allRepoFiles: options.allRepoFiles,
    targets,
    protocolMatch,
    maxPlans: Math.max(maxProbes, 8),
    accessPolicy: options.accessPolicy,
    sealedHarnessFiles: options.sandboxHarness?.harnessFiles,
  });

  if (!targetExecutionAllowed(options.allowTargetExecution)) {
    return {
      plans,
      admittedPlanIds: [],
      results: [],
      executionSkippedReason: 'target execution disabled; pass --execute-target with a sealed execution manifest',
    };
  }

  if (process.env.ARGUS_INVARIANT_PROBES === 'false') {
    return { plans, admittedPlanIds: [], results: [], executionSkippedReason: 'ARGUS_INVARIANT_PROBES=false' };
  }

  if (!options.executionContext || !options.sandboxHarness) {
    return {
      plans,
      admittedPlanIds: [],
      results: [],
      executionSkippedReason: options.executionContext?.sandboxAvailable
        ? 'sandbox execution requires a broker-bound target identity and an independently authored immutable harness'
        : 'sandbox backend unavailable; refusing a direct target-process fallback',
    };
  }

  const timeoutMs = envPositiveInt('ARGUS_INVARIANT_PROBE_TIMEOUT_MS') ?? 120_000;
  const harnessBoundPlans = plans.filter((plan) => planExistsInSealedHarness(plan, options.sandboxHarness!));
  const selectedPlans = selectExecutableInvariantProbePlans(harnessBoundPlans, maxProbes);
  if (selectedPlans.length === 0) {
    return {
      plans,
      admittedPlanIds: [],
      results: [],
      executionSkippedReason:
        'sealed execution harness contains no exact test path or contract selected by an executable invariant plan',
    };
  }

  const results: InvariantExecutionProbeResult[] = [];
  for (const plan of selectedPlans) {
    throwIfAuditCancelled(options.signal);
    const [command, ...args] = plan.command;
    const result = basename(command).toLowerCase() === 'forge'
      ? await runBoundFoundry(args, plan.timeoutMs ?? timeoutMs, options.executionContext, options.sandboxHarness, options.signal)
      : skippedBoundExecution('only fully bound Foundry probe plans have passed the native sandbox gate', plan.command);
    results.push({
      ...result,
      name: plan.id,
      reason: result.reason ? `${plan.reason}; ${result.reason}` : plan.reason,
      targetIds: plan.targetIds,
      plan,
      verification: verifyInvariantProbeExecution(plan, result),
    });
  }
  return { plans, admittedPlanIds: selectedPlans.map((plan) => plan.id), results };

}

export async function runRepositoryExecutionProbe(
  _repoPath: string,
  chain: ChainType,
  _framework?: Framework | string | null,
  allowTargetExecution?: boolean,
  executionContext?: TargetExecutionContext,
  sandboxHarness?: SandboxExecutionHarness,
  signal?: AbortSignal,
): Promise<ExecutionProbeResult> {
  if (!targetExecutionAllowed(allowTargetExecution)) {
    return {
      tool: 'none',
      command: [],
      status: 'skipped',
      failureKind: 'none',
      durationMs: 0,
      stdout: '',
      stderr: '',
      reason: 'target execution disabled; pass --execute-target with a sealed execution manifest',
    };
  }
  if (process.env.ARGUS_EXECUTION_PROBES === 'false') {
    return {
      tool: 'none',
      command: [],
      status: 'skipped',
      failureKind: 'none',
      durationMs: 0,
      stdout: '',
      stderr: '',
      reason: 'ARGUS_EXECUTION_PROBES=false',
    };
  }

  if (!executionContext || !sandboxHarness) {
    return skippedBoundExecution(executionContext?.sandboxAvailable
      ? 'sandbox execution requires a broker-bound target identity and an independently authored immutable harness'
      : 'sandbox backend unavailable; refusing a direct target-process fallback');
  }
  if (chain !== 'evm') {
    return skippedBoundExecution('only Foundry has passed the native build-capable sandbox gate');
  }
  const timeoutMs = envPositiveInt('ARGUS_EXECUTION_PROBE_TIMEOUT_MS') ?? 120_000;
  return runBoundFoundry(['build'], timeoutMs, executionContext, sandboxHarness, signal);

}

export function formatExecutionProbeEvidence(result: ExecutionProbeResult): string {
  const command = result.command.length > 0 ? result.command.join(' ') : '(none)';
  const details = [
    `tool=${result.tool}`,
    `status=${result.status}`,
    result.failureKind ? `failure_kind=${result.failureKind}` : '',
    `command=${command}`,
    `duration_ms=${result.durationMs}`,
    result.reason ? `reason=${result.reason}` : '',
  ].filter(Boolean).join('; ');
  const output = [result.stdout, result.stderr].filter(Boolean).join('\n');
  return output ? `${details}\n${truncate(output, 2_000)}` : details;
}

export function formatInvariantProbeEvidence(results: InvariantExecutionProbeResult[]): string {
  if (results.length === 0) return 'no invariant execution probes were run';
  return results.map((result) => {
    const targetText = result.targetIds.length > 0 ? `targets=${result.targetIds.join(',')}` : 'targets=unmapped';
    return [
      `probe=${result.name}`,
      `reason=${result.reason}`,
      targetText,
      `verification=${result.verification?.verdict ?? 'diagnostic'}`,
      `identity_verified=${result.verification?.identityVerified ?? false}`,
      `verification_reason=${result.verification?.reason ?? 'legacy probe result without explicit verification contract'}`,
      formatExecutionProbeEvidence(result),
    ].join('; ');
  }).join('\n\n');
}
