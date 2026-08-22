import type { HunterRunResult } from '../agents/coordinator.js';

export type ComparisonArmKind = 'provider' | 'manual-control';
export type LaneTerminalState = 'completed' | 'refused' | 'failed' | 'missing';

export interface ComparisonArm {
  armId: string;
  kind: ComparisonArmKind;
  sourceBundleSha256: string;
  hunterRuns: readonly HunterRunResult[];
}

export interface LaneCoverageRow {
  callName: string;
  arms: Record<string, LaneTerminalState>;
  ensembleComplete: boolean;
  repairRequired: boolean;
}

function fallbackCallName(run: HunterRunResult): string {
  return `${run.hunter}:round${run.round}:batch${run.batch}`;
}

function terminalState(run: HunterRunResult): LaneTerminalState {
  if (run.outputStatus === 'policy-refusal') return 'refused';
  if (run.failureKind || run.error || run.outputStatus === 'provider-failure' || run.outputStatus === 'content-filter') {
    return 'failed';
  }
  return 'completed';
}

/**
 * Compare independently completed arms without treating cross-provider
 * agreement as proof. A repair is scheduled only when no arm completed the
 * required lane.
 */
export function buildLaneCoverageMatrix(
  arms: readonly ComparisonArm[],
  expectedCallNames: readonly string[] = [],
): LaneCoverageRow[] {
  const sourceHashes = new Set(arms.map((arm) => arm.sourceBundleSha256));
  if (sourceHashes.size > 1) {
    throw new Error('Comparison arms do not share the same sealed source-bundle identity');
  }
  const laneNames = new Set(expectedCallNames);
  const byArm = new Map<string, Map<string, LaneTerminalState>>();
  for (const arm of arms) {
    const lanes = new Map<string, LaneTerminalState>();
    for (const run of arm.hunterRuns) {
      const callName = run.callName ?? fallbackCallName(run);
      laneNames.add(callName);
      lanes.set(callName, terminalState(run));
    }
    byArm.set(arm.armId, lanes);
  }

  return [...laneNames].sort().map((callName) => {
    const states = Object.fromEntries(arms.map((arm) => [
      arm.armId,
      byArm.get(arm.armId)?.get(callName) ?? 'missing',
    ])) as Record<string, LaneTerminalState>;
    const ensembleComplete = Object.values(states).includes('completed');
    return {
      callName,
      arms: states,
      ensembleComplete,
      repairRequired: !ensembleComplete,
    };
  });
}

export function repairLaneNames(rows: readonly LaneCoverageRow[]): string[] {
  return rows.filter((row) => row.repairRequired).map((row) => row.callName);
}
