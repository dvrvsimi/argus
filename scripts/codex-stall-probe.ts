/**
 * Codex stall probe — isolated live diagnostic for the systematic codex
 * upstream stalls. Runs N concurrent single-turn calls through the REAL
 * provider path (router -> runner -> gateway -> sandboxed worker) with a tiny
 * synthetic prompt and reports structural timing only: time to first upstream
 * activity, duration, outcome/failure kind. No prompts, responses, or
 * credentials are printed.
 *
 * Usage: node --import tsx scripts/codex-stall-probe.ts [concurrency=1] [timeoutMs=120000]
 */
import { ModelRouter } from '../src/providers/router.js';
import { CodexProvider } from '../src/providers/codex.js';
import { ProviderCallRunner } from '../src/providers/runner.js';
import type { CallIntent, ModelCallOptions } from '../src/providers/types.js';

const concurrency = Math.max(1, Number(process.argv[2] ?? 1) || 1);
const timeoutMs = Math.max(15_000, Number(process.argv[3] ?? 120_000) || 120_000);

const router = new ModelRouter({ defaultProvider: 'codex' });
router.register(new CodexProvider());

const intent = (): CallIntent => ({
  role: 'hunter', providerMode: 'strict', requestedProvider: 'codex',
  modelSource: 'role-default', requirements: {}, sideEffectClass: 'idempotent',
});

async function probe(index: number): Promise<void> {
  const start = Date.now();
  let firstActivityMs: number | undefined;
  let heartbeats = 0;
  const options: ModelCallOptions = {
    prompt: 'Reply with the single word: ok',
    systemPrompt: 'You are a connectivity probe. Answer briefly.',
    model: 'gpt-5.5',
    callName: `stall_probe_${index}`,
    maxTurns: 1,
    attemptTimeoutMs: timeoutMs,
    onActivity: () => {
      heartbeats++;
      firstActivityMs ??= Date.now() - start;
    },
  };
  try {
    const { outcome } = await new ProviderCallRunner(router).runForResult(intent(), options);
    const durationMs = Date.now() - start;
    if (outcome.kind === 'failed') {
      const failure = outcome.attempts.at(-1)?.failure;
      console.log(JSON.stringify({
        index, ok: false, durationMs, heartbeats,
        firstActivityMs: firstActivityMs ?? null,
        failureKind: failure?.kind ?? 'unknown',
        terminationStage: failure?.terminationStage ?? null,
        message: failure?.message ?? '',
        attempts: outcome.attempts.length,
      }));
    } else {
      console.log(JSON.stringify({
        index, ok: true, durationMs, heartbeats,
        firstActivityMs: firstActivityMs ?? null,
        outcome: outcome.kind,
        attempts: outcome.attempts.length,
      }));
    }
  } catch (error) {
    console.log(JSON.stringify({
      index, ok: false, durationMs: Date.now() - start, heartbeats,
      firstActivityMs: firstActivityMs ?? null,
      thrown: error instanceof Error ? `${error.name}: ${error.message.slice(0, 120)}` : String(error),
    }));
  }
}

console.log(JSON.stringify({ event: 'probe_start', concurrency, timeoutMs, at: new Date().toISOString() }));
await Promise.all(Array.from({ length: concurrency }, (_, i) => probe(i)));
console.log(JSON.stringify({ event: 'probe_done', at: new Date().toISOString() }));
