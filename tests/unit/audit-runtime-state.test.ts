import { describe, expect, it } from 'vitest';

import {
  clearRepositoryAccessPolicy,
  getRepositoryAccessPolicy,
  resolveModelForRole,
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

  it('isolates per-task model overrides across concurrent audits', async () => {
    const run = (auditId: string, model: string) => runWithAuditRuntimeState({
      auditId,
      routerEnabled: true,
      modelOverrides: { meta_hunter: model },
    }, async () => {
      await new Promise<void>((resolve) => setTimeout(resolve, 5));
      expect(resolveModelForRole('meta_hunter')).toBe(model);
    });

    await Promise.all([
      run('audit-model-a', 'gpt-5.6-sol'),
      run('audit-model-b', 'k3-256k'),
    ]);
  });

  it('uses GPT-5.6 for Codex meta-hunter and falsifier task defaults', async () => {
    const previousMeta = process.env.ARGUS_META_HUNTER_MODEL;
    const previousFalsifier = process.env.ARGUS_FALSIFIER_MODEL;
    const previousGlobal = process.env.ARGUS_MODEL;
    try {
      delete process.env.ARGUS_META_HUNTER_MODEL;
      delete process.env.ARGUS_FALSIFIER_MODEL;
      delete process.env.ARGUS_MODEL;
      await runWithAuditRuntimeState({ auditId: 'audit-codex-models', routerEnabled: true }, async () => {
        getRouter({ defaultProvider: 'codex' });
        expect(resolveModelForRole('meta_hunter')).toBe('gpt-5.6-sol');
        expect(resolveModelForRole('falsifier')).toBe('gpt-5.6-sol');
      });
    } finally {
      if (previousMeta === undefined) delete process.env.ARGUS_META_HUNTER_MODEL;
      else process.env.ARGUS_META_HUNTER_MODEL = previousMeta;
      if (previousFalsifier === undefined) delete process.env.ARGUS_FALSIFIER_MODEL;
      else process.env.ARGUS_FALSIFIER_MODEL = previousFalsifier;
      if (previousGlobal === undefined) delete process.env.ARGUS_MODEL;
      else process.env.ARGUS_MODEL = previousGlobal;
    }
  });

  it('uses K3 256k for smaller Kimi Code lanes without role flags', async () => {
    const previousCodeKey = process.env.KIMI_CODE_API_KEY;
    const previousPlatformKey = process.env.MOONSHOT_API_KEY;
    try {
      process.env.KIMI_CODE_API_KEY = 'membership-secret';
      delete process.env.MOONSHOT_API_KEY;
      await runWithAuditRuntimeState({ auditId: 'audit-kimi-models', routerEnabled: true }, async () => {
        getRouter({ defaultProvider: 'kimi' });
        expect(resolveModelForRole('recon')).toBe('k3-256k');
        expect(resolveModelForRole('hunter')).toBe('k3-256k');
        expect(resolveModelForRole('validator')).toBe('k3-256k');
        expect(resolveModelForRole('hunter_adversarial')).toBe('k3');
        expect(resolveModelForRole('meta_hunter')).toBe('k3');
        expect(resolveModelForRole('falsifier')).toBe('k3');
      });
    } finally {
      if (previousCodeKey === undefined) delete process.env.KIMI_CODE_API_KEY;
      else process.env.KIMI_CODE_API_KEY = previousCodeKey;
      if (previousPlatformKey === undefined) delete process.env.MOONSHOT_API_KEY;
      else process.env.MOONSHOT_API_KEY = previousPlatformKey;
    }
  });

  it('resolves adversarial models from the meta-hunter provider override', async () => {
    const previousAdversarial = process.env.ARGUS_HUNTER_ADVERSARIAL_MODEL;
    const previousGlobal = process.env.ARGUS_MODEL;
    try {
      delete process.env.ARGUS_HUNTER_ADVERSARIAL_MODEL;
      delete process.env.ARGUS_MODEL;
      await runWithAuditRuntimeState({ auditId: 'audit-mixed-models', routerEnabled: true }, async () => {
        getRouter({
          defaultProvider: 'kimi',
          providerOverrides: { meta_hunter: 'codex', falsifier: 'codex' },
        });
        expect(resolveModelForRole('hunter_adversarial')).toBe('gpt-5.6-sol');
        expect(resolveModelForRole('meta_hunter')).toBe('gpt-5.6-sol');
        expect(resolveModelForRole('falsifier')).toBe('gpt-5.6-sol');
      });
    } finally {
      if (previousAdversarial === undefined) delete process.env.ARGUS_HUNTER_ADVERSARIAL_MODEL;
      else process.env.ARGUS_HUNTER_ADVERSARIAL_MODEL = previousAdversarial;
      if (previousGlobal === undefined) delete process.env.ARGUS_MODEL;
      else process.env.ARGUS_MODEL = previousGlobal;
    }
  });
});
