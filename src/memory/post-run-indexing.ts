import type { VerdictStore } from '../feedback/store.js';
import type { AttackMemoryStore } from './attack-memory.js';
import type { MemoryStore } from './store.js';

type BlackboardInput = Parameters<AttackMemoryStore['updateBlackboardFromAudit']>[0];

export interface PostRunMemoryIndexingInput extends BlackboardInput {
  enabled: boolean;
  attackMemoryStore: Pick<AttackMemoryStore, 'updateBlackboardFromAudit'>;
  storageMemoryStore: Pick<MemoryStore, 'syncFromReports'>;
  verdictStore: VerdictStore;
  log: (message: string) => void;
}

export interface PostRunMemoryIndexingResult {
  blackboardUpdated: boolean;
  reportMemorySynced: boolean;
  warnings: string[];
}

function conciseError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/\s+/gu, ' ').trim().slice(0, 500) || 'unknown storage error';
}

/**
 * Persist optional cross-run indexes after core audit artifacts are committed.
 * These stores are maintenance aids, never part of the audit verdict, so a
 * storage failure is returned as an operator-visible warning rather than
 * changing a completed audit into a pipeline failure.
 */
export async function runPostRunMemoryIndexing(
  input: PostRunMemoryIndexingInput,
): Promise<PostRunMemoryIndexingResult> {
  if (!input.enabled) {
    return { blackboardUpdated: false, reportMemorySynced: false, warnings: [] };
  }

  const warnings: string[] = [];
  let blackboardUpdated = false;
  let reportMemorySynced = false;

  try {
    const blackboard = await input.attackMemoryStore.updateBlackboardFromAudit({
      auditId: input.auditId,
      target: input.target,
      candidates: input.candidates,
      findings: input.findings,
    });
    blackboardUpdated = true;
    input.log(
      `[MEMORY] Blackboard updated: ${blackboard.still_smells.length} smells, ` +
      `${blackboard.runtime_dependencies.length} runtime dependencies`,
    );
  } catch (error) {
    warnings.push(`Blackboard indexing failed: ${conciseError(error)}`);
  }

  try {
    await input.storageMemoryStore.syncFromReports(input.verdictStore);
    reportMemorySynced = true;
  } catch (error) {
    warnings.push(`Report-memory indexing failed: ${conciseError(error)}`);
  }

  for (const warning of warnings) input.log(`[MEMORY][WARNING] ${warning}`);
  return { blackboardUpdated, reportMemorySynced, warnings };
}
