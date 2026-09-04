import type { ProtocolMatch } from '../context/protocol-context.js';
import type { InvariantTarget } from '../invariants/targets.js';
import {
  materializeInvariantProbePlans,
  type MaterializedProbeSet,
} from '../invariants/probe-materializer.js';
import type { ChainType, FileContent, Framework } from '../types/index.js';
import {
  runInvariantExecutionProbes,
  runRepositoryExecutionProbe,
  type SandboxExecutionHarness,
  type ExecutionProbeResult,
  type InvariantExecutionProbeRun,
} from '../verify/execution.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';
import {
  createScopedExecutionWorkspace,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';

export interface VerificationPreflightInput {
  auditId: string;
  repoPath: string;
  chain: ChainType;
  invariantTargets: InvariantTarget[];
  protocolMatch?: ProtocolMatch | null;
  framework?: Framework | string | null;
  files?: FileContent[];
  allRepoFiles?: string[];
  generatedProbeOutputDir?: string;
  allowTargetExecution?: boolean;
  /** Audit-scoped execution context (roadmap §3.1) for probe subprocesses. */
  executionContext?: TargetExecutionContext;
  /** Full broker/harness/root binding required before any target-derived process runs. */
  sandboxHarness?: SandboxExecutionHarness;
  accessPolicy?: RepositoryAccessPolicy | null;
  signal?: AbortSignal;
  logger?: (message: string) => void;
}

export interface VerificationPreflightResult {
  executionProbe: ExecutionProbeResult;
  invariantProbeRun: InvariantExecutionProbeRun;
  materializedProbeSet: MaterializedProbeSet | null;
}

function log(input: VerificationPreflightInput, message: string): void {
  input.logger?.(message);
}

export async function runVerificationPreflight(
  input: VerificationPreflightInput,
): Promise<VerificationPreflightResult> {
  const workspace = input.accessPolicy?.scoped
    ? await createScopedExecutionWorkspace(input.accessPolicy)
    : undefined;
  const executionRoot = workspace?.root ?? input.repoPath;
  try {
    log(input, workspace
      ? `[EXEC] Running bounded repository execution probe in scoped workspace (${workspace.files.length} files)...`
      : '[EXEC] Running bounded repository execution probe...');
    const executionProbe = await runRepositoryExecutionProbe(
      executionRoot,
      input.chain,
      input.framework,
      input.allowTargetExecution,
      input.executionContext,
      input.sandboxHarness,
      input.signal,
    );
    log(input, `[EXEC] ${executionProbe.tool}: ${executionProbe.status}${executionProbe.reason ? ` (${executionProbe.reason})` : ''}`);

    log(input, '[INVARIANTS] Running protocol invariant probes...');
    const invariantProbeRun = await runInvariantExecutionProbes(
      executionRoot,
      input.chain,
      input.invariantTargets,
      input.protocolMatch,
      {
        framework: input.framework,
        files: input.files,
        allRepoFiles: input.allRepoFiles,
        allowTargetExecution: input.allowTargetExecution,
        executionContext: input.executionContext,
        sandboxHarness: input.sandboxHarness,
        accessPolicy: input.accessPolicy,
        signal: input.signal,
      },
    );

    let materializedProbeSet: MaterializedProbeSet | null = null;
    if (invariantProbeRun.plans.length > 0) {
      const executablePlans = invariantProbeRun.plans.filter((plan) => plan.executable).length;
      const recipePlans = invariantProbeRun.plans.filter((plan) => !plan.executable).length;
      const leadPlans = invariantProbeRun.plans.filter((plan) => (plan.leadIds?.length ?? 0) > 0).length;
      const leadRecipePlans = invariantProbeRun.plans.filter((plan) => (plan.leadIds?.length ?? 0) > 0 && !plan.executable).length;
      log(input, `[INVARIANTS] planned ${invariantProbeRun.plans.length} probe(s): ${executablePlans} executable, ${recipePlans} recipe/static${leadPlans > 0 ? `; ${leadPlans} lead-derived (${leadRecipePlans} recipe/static)` : ''}`);
      if (recipePlans > 0) {
        materializedProbeSet = await materializeInvariantProbePlans(
          input.auditId,
          invariantProbeRun.plans,
          input.invariantTargets,
          {
            ...(input.generatedProbeOutputDir ? { outputDir: input.generatedProbeOutputDir } : {}),
            files: input.files,
          },
        );
        log(input, `[INVARIANTS] materialized ${materializedProbeSet.artifacts.length} recipe probe artifact(s) in ${materializedProbeSet.dir}`);
      }
    }

    if (invariantProbeRun.results.length === 0) {
      log(input, `[INVARIANTS] ${invariantProbeRun.executionSkippedReason ?? 'no executable invariant probes selected'}`);
    } else {
      for (const probe of invariantProbeRun.results) {
        log(input, `[INVARIANTS] ${probe.name}: ${probe.status} (${probe.command.join(' ')})`);
      }
    }

    return {
      executionProbe,
      invariantProbeRun,
      materializedProbeSet,
    };
  } finally {
    await workspace?.cleanup().catch(() => {});
  }
}
