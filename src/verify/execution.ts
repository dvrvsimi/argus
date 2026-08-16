import { execFile } from 'child_process';
import { existsSync, readdirSync, statSync } from 'fs';
import { join, relative } from 'path';
import type { ChainType, FileContent, Framework } from '../types/index.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import { planInvariantProbes, type InvariantProbePlan } from '../invariants/probe-planner.js';
import { envNonNegativeInt, envPositiveInt } from '../utils/env.js';
import { sanitizedTargetEnv } from '../utils/child-env.js';

export interface ExecutionProbeResult {
  tool: 'forge' | 'cargo' | 'anchor' | 'npm' | 'npx' | 'command' | 'none';
  command: string[];
  status: 'passed' | 'failed' | 'skipped' | 'timeout' | 'tool-missing';
  failureKind?: ProbeFailureKind;
  durationMs: number;
  stdout: string;
  stderr: string;
  reason?: string;
}

export type ProbeFailureKind =
  | 'none'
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
}

export interface RunInvariantExecutionProbeOptions {
  framework?: Framework | string | null;
  files?: FileContent[];
  allRepoFiles?: string[];
  /** Execute code/config from the target repository. Off by default for untrusted clones. */
  allowTargetExecution?: boolean;
}

export interface InvariantExecutionProbeRun {
  plans: InvariantProbePlan[];
  results: InvariantExecutionProbeResult[];
  executionSkippedReason?: string;
}

const DEFAULT_MAX_INVARIANT_PROBES = 8;

const NESTED_HARNESS_IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'lib',
  'out',
  'artifacts',
  'cache',
  'broadcast',
  'coverage',
]);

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
  return explicit === true || process.env.ARGUS_ALLOW_TARGET_EXECUTION === 'true';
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

function isForgeBuildCommand(command: string, args: string[]): boolean {
  return command === 'forge' && args[0] === 'build';
}

function findNestedHarnessRoots(
  repoPath: string,
  names: string[],
  maxDepth = 3,
): string[] {
  const roots: Array<{ path: string; depth: number; priority: number }> = [];
  const visit = (dir: string, depth: number): void => {
    if (depth > maxDepth) return;
    if (names.some((name) => existsSync(join(dir, name)))) {
      const rel = relative(repoPath, dir);
      const lower = rel.toLowerCase();
      roots.push({
        path: dir,
        depth,
        priority:
          /\bdeployed\b/.test(lower) ? 0 :
            /\bsrc\b|\bcontracts\b/.test(lower) ? 1 :
              2,
      });
      return;
    }

    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (NESTED_HARNESS_IGNORE_DIRS.has(entry)) continue;
      const child = join(dir, entry);
      try {
        if (statSync(child).isDirectory()) visit(child, depth + 1);
      } catch {
        // Ignore disappearing or unreadable children during bounded discovery.
      }
    }
  };

  visit(repoPath, 0);
  return roots
    .sort((a, b) =>
      a.depth - b.depth ||
      a.priority - b.priority ||
      a.path.localeCompare(b.path),
    )
    .map((root) => root.path);
}

async function runCommandAtNestedRoot(
  repoPath: string,
  roots: string[],
  command: string,
  args: string[],
  timeoutMs: number,
): Promise<ExecutionProbeResult | null> {
  const root = roots[0];
  if (!root || root === repoPath) return null;
  const result = await runCommand(command, args, root, timeoutMs);
  const rel = relative(repoPath, root) || '.';
  return {
    ...result,
    reason: result.reason
      ? `nested harness root=${rel}; ${result.reason}`
      : `nested harness root=${rel}`,
  };
}

function hasViaIrArg(args: string[]): boolean {
  return args.includes('--via-ir') || args.includes('--via_ir');
}

function isStackTooDeepCompileFailure(text: string): boolean {
  return /\bstack too deep\b/i.test(text) && /\bvia-ir\b|\bviaIR\b/i.test(text);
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
    .filter((item) => item.plan.executable && item.plan.command.length > 0)
    .sort((a, b) =>
      b.score - a.score ||
      b.plan.confidence - a.plan.confidence ||
      a.index - b.index,
    )
    .slice(0, maxProbes)
    .map((item) => item.plan);
}

function runCommand(
  command: string,
  args: string[],
  cwd: string,
  timeoutMs: number,
): Promise<ExecutionProbeResult> {
  const start = Date.now();
  return new Promise((resolve) => {
    execFile(
      command,
      args,
      {
        cwd,
        env: sanitizedTargetEnv(),
        timeout: timeoutMs,
        maxBuffer: 2_000_000,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        const durationMs = Date.now() - start;
        const output = {
          tool: command === 'forge'
            ? 'forge' as const
            : command === 'anchor'
              ? 'anchor' as const
              : command === 'npm'
                ? 'npm' as const
                : command === 'npx'
                  ? 'npx' as const
                  : command === 'cargo'
                    ? 'cargo' as const
                    : 'command' as const,
          command: [command, ...args],
          durationMs,
          stdout: truncate(stdout ?? ''),
          stderr: truncate(stderr ?? ''),
        };

        if (!error) {
          resolve({ ...output, status: 'passed', failureKind: 'none' });
          return;
        }

        const err = error as NodeJS.ErrnoException & { signal?: NodeJS.Signals | null };
        if (err.code === 'ENOENT') {
          resolve({ ...output, status: 'tool-missing', failureKind: 'tool-missing', reason: `${command} not found on PATH` });
          return;
        }
        if (err.signal === 'SIGTERM' || err.signal === 'SIGKILL') {
          resolve({ ...output, status: 'timeout', failureKind: 'timeout', reason: `${command} exceeded ${timeoutMs / 1000}s timeout` });
          return;
        }
        const combinedOutput = [stdout, stderr, error.message].filter(Boolean).join('\n');
        if (
          isForgeBuildCommand(command, args) &&
          !hasViaIrArg(args) &&
          isStackTooDeepCompileFailure(combinedOutput)
        ) {
          runCommand(command, [...args, '--via-ir'], cwd, timeoutMs).then((retry) => {
            resolve({
              ...retry,
              reason: retry.reason
                ? `retried with --via-ir after stack-too-deep compile failure; ${retry.reason}`
                : 'retried with --via-ir after stack-too-deep compile failure',
            });
          });
          return;
        }
        const failed = { ...output, status: 'failed' as const, reason: error.message };
        resolve({ ...failed, failureKind: classifyProbeFailure(failed) });
      },
    );
  });
}

export function classifyProbeFailure(result: Pick<ExecutionProbeResult, 'status' | 'stdout' | 'stderr' | 'reason'>): ProbeFailureKind {
  if (result.status === 'passed' || result.status === 'skipped') return 'none';
  if (result.status === 'timeout') return 'timeout';
  if (result.status === 'tool-missing') return 'tool-missing';

  const output = [result.stdout, result.stderr, result.reason].filter(Boolean).join('\n').toLowerCase();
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
  });

  if (!targetExecutionAllowed(options.allowTargetExecution)) {
    return {
      plans,
      results: [],
      executionSkippedReason: 'target execution disabled; pass --execute-target or set ARGUS_ALLOW_TARGET_EXECUTION=true only for trusted/sandboxed clones',
    };
  }

  if (process.env.ARGUS_INVARIANT_PROBES === 'false') {
    return { plans, results: [], executionSkippedReason: 'ARGUS_INVARIANT_PROBES=false' };
  }

  const timeoutMs = envPositiveInt('ARGUS_INVARIANT_PROBE_TIMEOUT_MS') ?? 120_000;
  const executablePlans = selectExecutableInvariantProbePlans(plans, maxProbes);

  const results: InvariantExecutionProbeResult[] = [];
  for (const plan of executablePlans) {
    const [command, ...args] = plan.command;
    const result = await runCommand(command, args, repoPath, plan.timeoutMs ?? timeoutMs);
    results.push({
      ...result,
      name: plan.id,
      reason: plan.reason,
      targetIds: plan.targetIds,
      plan,
    });
  }

  return { plans, results };
}

export async function runRepositoryExecutionProbe(
  repoPath: string,
  chain: ChainType,
  framework?: Framework | string | null,
  allowTargetExecution?: boolean,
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
      reason: 'target execution disabled; pass --execute-target or set ARGUS_ALLOW_TARGET_EXECUTION=true only for trusted/sandboxed clones',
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

  const timeoutMs = envPositiveInt('ARGUS_EXECUTION_PROBE_TIMEOUT_MS') ?? 120_000;
  const hasFoundry = existsSync(join(repoPath, 'foundry.toml')) || existsSync(join(repoPath, 'remappings.txt'));
  const hasHardhat = existsSync(join(repoPath, 'hardhat.config.ts')) || existsSync(join(repoPath, 'hardhat.config.js'));
  const hasCargo = existsSync(join(repoPath, 'Cargo.toml'));
  const hasAnchor = existsSync(join(repoPath, 'Anchor.toml'));
  const nestedFoundryRoots = hasFoundry ? [] : findNestedHarnessRoots(repoPath, ['foundry.toml', 'remappings.txt']);
  const nestedHardhatRoots = hasHardhat ? [] : findNestedHarnessRoots(repoPath, ['hardhat.config.ts', 'hardhat.config.js']);
  const nestedAnchorRoots = hasAnchor ? [] : findNestedHarnessRoots(repoPath, ['Anchor.toml']);
  const nestedCargoRoots = hasCargo ? [] : findNestedHarnessRoots(repoPath, ['Cargo.toml']);

  if (chain === 'evm' && hasHardhat && framework === 'hardhat') {
    return runCommand('npx', ['hardhat', 'compile'], repoPath, timeoutMs);
  }

  if (chain === 'evm' && hasFoundry) {
    return runCommand('forge', ['build'], repoPath, timeoutMs);
  }

  if (chain === 'evm' && nestedFoundryRoots.length > 0) {
    const result = await runCommandAtNestedRoot(repoPath, nestedFoundryRoots, 'forge', ['build'], timeoutMs);
    if (result) return result;
  }

  if (chain === 'evm' && hasHardhat) {
    return runCommand('npx', ['hardhat', 'compile'], repoPath, timeoutMs);
  }

  if (chain === 'evm' && nestedHardhatRoots.length > 0) {
    const result = await runCommandAtNestedRoot(repoPath, nestedHardhatRoots, 'npx', ['hardhat', 'compile'], timeoutMs);
    if (result) return result;
  }

  if (chain === 'solana' && hasAnchor) {
    return runCommand('anchor', ['build'], repoPath, timeoutMs);
  }

  if (chain === 'solana' && nestedAnchorRoots.length > 0) {
    const result = await runCommandAtNestedRoot(repoPath, nestedAnchorRoots, 'anchor', ['build'], timeoutMs);
    if (result) return result;
  }

  if ((chain === 'solana' || chain === 'stellar') && hasCargo) {
    return runCommand('cargo', ['test', '--no-run'], repoPath, timeoutMs);
  }

  if ((chain === 'solana' || chain === 'stellar') && nestedCargoRoots.length > 0) {
    const result = await runCommandAtNestedRoot(repoPath, nestedCargoRoots, 'cargo', ['test', '--no-run'], timeoutMs);
    if (result) return result;
  }

  return {
    tool: 'none',
    command: [],
    status: 'skipped',
    failureKind: 'none',
    durationMs: 0,
    stdout: '',
    stderr: '',
    reason: 'no supported execution harness detected',
  };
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
      formatExecutionProbeEvidence(result),
    ].join('; ');
  }).join('\n\n');
}
