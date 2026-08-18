import { describe, expect, it } from 'vitest';

import {
  clearRepositoryAccessPolicy,
  getRepositoryAccessPolicy,
  setRepositoryAccessPolicy,
} from '../../src/engine/sdk-client.js';
import {
  AttemptLedger,
  clearAttemptLedger,
  getAttemptLedger,
  setAttemptLedger,
} from '../../src/providers/attempt-ledger.js';
import { getRouter } from '../../src/providers/router.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';
import type { RepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import type { ProviderName } from '../../src/providers/types.js';

function policy(root: string): RepositoryAccessPolicy {
  return {
    root,
    primary: new Set(['src/Main.sol']),
    evidence: new Set(),
    excluded: new Set(),
    scoped: true,
    scopeSource: 'test',
  };
}

describe('per-audit async runtime state', () => {
  it('isolates routers, access policies, and attempt ledgers across concurrent audits', async () => {
    const run = async (auditId: string, provider: ProviderName, root: string) =>
      runWithAuditRuntimeState({ auditId, routerEnabled: true }, async () => {
        const expectedPolicy = policy(root);
        const expectedLedger = new AttemptLedger();
        setRepositoryAccessPolicy(expectedPolicy);
        setAttemptLedger(expectedLedger);
        const router = getRouter({ defaultProvider: provider });

        await new Promise<void>((resolve) => setTimeout(resolve, 5));

        expect(getRepositoryAccessPolicy()).toBe(expectedPolicy);
        expect(getAttemptLedger()).toBe(expectedLedger);
        expect(router.getConfig().defaultProvider).toBe(provider);
        expect(getRouter()).toBe(router);

        clearRepositoryAccessPolicy();
        clearAttemptLedger();
        expect(getRepositoryAccessPolicy()).toBeNull();
        expect(getAttemptLedger()).toBeNull();
      });

    await Promise.all([
      run('audit-a', 'openai', '/tmp/argus-a'),
      run('audit-b', 'codex', '/tmp/argus-b'),
    ]);
  });
});
