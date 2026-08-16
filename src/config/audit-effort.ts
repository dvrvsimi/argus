import type { EffortLevel } from '../engine/sdk-client.js';

export type AuditEffort = 'fast' | 'balanced' | 'thorough';

export interface AuditEffortDefaults {
  reconEffort: EffortLevel;
  narrowAutoScope: boolean;
  targetedDiscovery: { maxTasks: number; maxTasksPerFile: number; maxSlicesPerTask: number };
  graphBaseTokens: number;
  slotGraphHypotheses: number;
  refreshSlotGraph: boolean;
  useHistoricalMemory: boolean;
}

const DEFAULTS: Record<AuditEffort, AuditEffortDefaults> = {
  fast: {
    reconEffort: 'low', narrowAutoScope: true,
    targetedDiscovery: { maxTasks: 4, maxTasksPerFile: 2, maxSlicesPerTask: 5 },
    graphBaseTokens: 4096, slotGraphHypotheses: 10,
    refreshSlotGraph: false, useHistoricalMemory: true,
  },
  balanced: {
    reconEffort: 'low', narrowAutoScope: true,
    targetedDiscovery: { maxTasks: 8, maxTasksPerFile: 3, maxSlicesPerTask: 7 },
    graphBaseTokens: 4096, slotGraphHypotheses: 15,
    refreshSlotGraph: false, useHistoricalMemory: true,
  },
  thorough: {
    reconEffort: 'medium', narrowAutoScope: false,
    targetedDiscovery: { maxTasks: 24, maxTasksPerFile: 6, maxSlicesPerTask: 10 },
    graphBaseTokens: 8192, slotGraphHypotheses: 30,
    refreshSlotGraph: true, useHistoricalMemory: false,
  },
};

export function auditEffortDefaults(effort: AuditEffort): AuditEffortDefaults {
  const defaults = DEFAULTS[effort];
  return {
    ...defaults,
    targetedDiscovery: { ...defaults.targetedDiscovery },
  };
}
