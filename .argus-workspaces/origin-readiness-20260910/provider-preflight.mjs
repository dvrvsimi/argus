import { performance } from 'node:perf_hooks';
import { CodexProvider } from '../../src/providers/codex.ts';
import { KimiProvider } from '../../src/providers/kimi.ts';
import { inferKimiSurface } from '../../src/providers/kimi-config.ts';

const roles = ['recon', 'hunter', 'meta_hunter', 'falsifier'];

async function codexPreflight() {
  const provider = new CodexProvider();
  const models = [...new Set(roles.map((role) => provider.defaultModelForRole(role)))];
  const started = performance.now();
  const checks = [];
  for (const model of models) {
    try {
      provider.validateConfiguration(model, 'hunter');
      await provider.prepareConfiguration(model, 'hunter');
      checks.push({ model, status: 'ready' });
    } catch (error) {
      checks.push({ model, status: 'failed', errorType: error instanceof Error ? error.name : typeof error });
    }
  }
  return { available: provider.isAvailable(), durationMs: Math.round(performance.now() - started), checks };
}

function kimiPreflight() {
  const provider = new KimiProvider();
  const available = provider.isAvailable();
  let surface = null;
  let status = available ? 'ready-offline-only' : 'unavailable';
  const checks = [];
  try {
    surface = inferKimiSurface();
    for (const role of roles) {
      const model = provider.defaultModelForRole(role);
      provider.validateConfiguration(model, role);
      checks.push({ role, model, status: 'configuration-valid' });
    }
  } catch (error) {
    status = 'failed';
    checks.push({ status: 'failed', errorType: error instanceof Error ? error.name : typeof error });
  }
  return { available, surface, status, liveQuotaVerified: false, checks };
}

console.log(JSON.stringify({ codex: await codexPreflight(), kimi: kimiPreflight() }));
