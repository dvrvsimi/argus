import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { createManualReviewCheckpoint, type ManualReviewCheckpoint } from '../../src/manual/manual-review-checkpoint.js';
import { runManualReviewUnit, type ManualReviewUnitSpec } from '../../src/manual/manual-review-runner.js';
import type { ManualPromptComponent } from '../../src/manual/manual-prompt-injection.js';
import { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import type { ModelCallOptions, ModelCallResult, ModelProvider, RouterConfig } from '../../src/providers/types.js';

const auditId = 'synthetic-manual-audit';
const sourceBundleIdentity = 'a'.repeat(64);

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function sourceComponent(overrides: Partial<ManualPromptComponent> = {}): ManualPromptComponent {
  const content = 'contract Synthetic { function settle() external {} }';
  return {
    auditId,
    origin: 'current-run',
    kind: 'source-bundle',
    name: 'source_bundle',
    bindingId: sourceBundleIdentity,
    content,
    contentSha256: sha256(content),
    bytes: Buffer.byteLength(content),
    ...overrides,
  };
}

function reviewUnit(unitId: string): ManualReviewUnitSpec {
  return {
    schemaVersion: 1,
    unitId,
    objective: 'Assess the synthetic settlement invariant.',
    targetFiles: ['src/Synthetic.sol'],
    targetFunctions: ['settle()'],
    invariantIds: ['INV-SYNTHETIC'],
    evidenceHandleIds: ['synthetic-evidence'],
    exclusions: ['No external systems'],
  };
}

function resultText(checkpoint: ManualReviewCheckpoint, unitId: string, candidateId?: string): string {
  return JSON.stringify({
    schemaVersion: 1,
    auditId,
    sourceBundleIdentity,
    baseCheckpointSha256: checkpoint.checkpointSha256,
    unitId,
    coverageStatus: 'complete',
    inspectedLocations: [{
      file: 'src/Synthetic.sol',
      functions: ['settle()'],
      evidenceHandleIds: ['synthetic-evidence'],
    }],
    candidates: candidateId ? [{
      id: candidateId,
      type: 'synthetic-accounting',
      status: 'unproven',
      severityGuess: 'high',
      location: { file: 'src/Synthetic.sol', function: 'settle()' },
      hypothesis: 'Synthetic current-run hypothesis.',
      evidence: 'Bound synthetic evidence.',
      nextProbe: 'Run the synthetic invariant probe.',
      evidenceHandleIds: ['synthetic-evidence'],
    }] : [],
    disprovedClaims: [],
    openQuestions: [],
    coverageNotes: ['Synthetic review complete.'],
  });
}

function modelResult(text: string, overrides: Partial<ModelCallResult> = {}): ModelCallResult {
  return {
    text,
    toolCalls: [],
    costUsd: 0,
    usage: { input_tokens: 1, output_tokens: 1 },
    durationMs: 1,
    stopReason: 'end_turn',
    sessionId: null,
    numTurns: 1,
    ...overrides,
  };
}

function provider(
  name: 'codex' | 'kimi',
  model: string,
  call: (options: ModelCallOptions) => Promise<ModelCallResult>,
): ModelProvider {
  return {
    name,
    supportsModel: (candidate) => candidate === model,
    supportsEffort: () => true,
    supportsBuiltInTools: () => false,
    supportsStructuredOutput: () => true,
    call,
  };
}

function runner(
  codex: ModelProvider,
  kimi: ModelProvider,
  overrides: Partial<RouterConfig> = {},
): ProviderCallRunner {
  const router = new ModelRouter({
    defaultProvider: 'codex',
    refusalFallback: true,
    refusalFallbackProvider: 'kimi',
    providerFallback: true,
    providerFallbackProvider: 'kimi',
    maxAttemptsPerProvider: 1,
    retryBaseDelayMs: 0,
    retryMaxDelayMs: 0,
    ...overrides,
  });
  router.register(codex);
  router.register(kimi);
  return new ProviderCallRunner(router);
}

describe('manual review runner', () => {
  it('passes the last committed checkpoint to Kimi after a Codex refusal', async () => {
    const calls: Array<{ provider: string; options: ModelCallOptions }> = [];
    let activeCheckpoint = createManualReviewCheckpoint({
      auditId,
      sourceBundleIdentity,
      plannedUnitIds: ['unit-one', 'unit-two'],
    });
    const codex = provider('codex', 'codex-model', async (options) => {
      calls.push({ provider: 'codex', options });
      if (options.callName.includes('unit-two')) {
        return modelResult('policy refusal', { stopReason: 'policy_refusal' });
      }
      return modelResult(resultText(activeCheckpoint, 'unit-one', 'candidate-one'));
    });
    const kimi = provider('kimi', 'kimi-model', async (options) => {
      calls.push({ provider: 'kimi', options });
      expect(options.prompt).toContain(activeCheckpoint.checkpointSha256);
      expect(options.prompt).toContain('candidate-one');
      return modelResult(resultText(activeCheckpoint, 'unit-two'));
    });
    const providerRunner = runner(codex, kimi);
    const first = await runManualReviewUnit({
      runner: providerRunner,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'hunter', chain: 'evm', hunter: 'accounting-invariants' },
      contextComponents: [sourceComponent()],
      checkpoint: activeCheckpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    });
    expect(first.status).toBe('completed');
    if (first.status !== 'completed') return;
    expect(first.promptPacket.providerCallName).toBe('manual_accounting-invariants_unit-one_s0');
    activeCheckpoint = first.checkpoint;

    const second = await runManualReviewUnit({
      runner: providerRunner,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'hunter', chain: 'evm', hunter: 'accounting-invariants' },
      contextComponents: [sourceComponent()],
      checkpoint: activeCheckpoint,
      unit: reviewUnit('unit-two'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    });
    expect(second.status).toBe('completed');
    if (second.status !== 'completed') return;
    expect(second.providerOutcome.attempts.map((attempt) => attempt.provider)).toEqual(['codex', 'kimi']);
    expect(second.providerOutcome.attempts[0].outcome).toBe('refused');
    expect(new Set(second.providerOutcome.attempts.map((attempt) => attempt.promptManifest?.id)).size).toBe(1);
    expect(second.checkpoint.remainingUnitIds).toEqual([]);
    expect(calls.filter((call) => call.options.callName.includes('unit-two'))).toHaveLength(2);
  });

  it('replays a truncated atomic unit on Kimi without committing malformed partial output', async () => {
    const checkpoint = createManualReviewCheckpoint({
      auditId,
      sourceBundleIdentity,
      plannedUnitIds: ['unit-one'],
    });
    const codex = provider('codex', 'codex-model', async () =>
      modelResult('{"schemaVersion":1', { stopReason: 'max_tokens' }));
    const kimi = provider('kimi', 'kimi-model', async () =>
      modelResult(resultText(checkpoint, 'unit-one')));
    const completed = await runManualReviewUnit({
      runner: runner(codex, kimi),
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent()],
      checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    });
    expect(completed.status).toBe('completed');
    expect(completed.providerOutcome.attempts.map((attempt) => attempt.outcome)).toEqual(['failed', 'completed']);
  });

  it('rejects malformed or substituted completed output without advancing the checkpoint', async () => {
    const checkpoint = createManualReviewCheckpoint({
      auditId,
      sourceBundleIdentity,
      plannedUnitIds: ['unit-one'],
    });
    const codex = provider('codex', 'codex-model', async () => modelResult(JSON.stringify({
      ...JSON.parse(resultText(checkpoint, 'unit-one')),
      baseCheckpointSha256: 'b'.repeat(64),
    })));
    const rejected = await runManualReviewUnit({
      runner: runner(codex, provider('kimi', 'kimi-model', async () => modelResult('unused'))),
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent()],
      checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    });
    expect(rejected.status).toBe('invalid-output');
    expect(rejected.checkpoint.checkpointSha256).toBe(checkpoint.checkpointSha256);
    expect(rejected.checkpoint.sequence).toBe(0);
  });

  it('rejects cross-audit context and duplicate unit execution before provider contact', async () => {
    const checkpoint = createManualReviewCheckpoint({
      auditId,
      sourceBundleIdentity,
      plannedUnitIds: ['unit-one'],
    });
    let providerCalls = 0;
    const codex = provider('codex', 'codex-model', async () => {
      providerCalls += 1;
      return modelResult(resultText(checkpoint, 'unit-one'));
    });
    const providerRunner = runner(codex, provider('kimi', 'kimi-model', async () => modelResult('unused')));
    await expect(runManualReviewUnit({
      runner: providerRunner,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent({ auditId: 'other-audit' })],
      checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    })).rejects.toThrow(/cross-audit/u);
    expect(providerCalls).toBe(0);

    const completed = await runManualReviewUnit({
      runner: providerRunner,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent()],
      checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    });
    expect(completed.status).toBe('completed');
    if (completed.status !== 'completed') return;
    await expect(runManualReviewUnit({
      runner: providerRunner,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent()],
      checkpoint: completed.checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    })).rejects.toThrow(/not open/u);
    expect(providerCalls).toBe(1);
  });

  it('fails preflight when refusal and failure fallback are not both pinned to Kimi', async () => {
    const checkpoint = createManualReviewCheckpoint({
      auditId,
      sourceBundleIdentity,
      plannedUnitIds: ['unit-one'],
    });
    let providerCalls = 0;
    const codex = provider('codex', 'codex-model', async () => {
      providerCalls += 1;
      return modelResult(resultText(checkpoint, 'unit-one'));
    });
    const kimi = provider('kimi', 'kimi-model', async () => modelResult('unused'));
    const unpinned = runner(codex, kimi, {
      refusalFallback: false,
      refusalFallbackProvider: undefined,
    });
    await expect(runManualReviewUnit({
      runner: unpinned,
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      contextComponents: [sourceComponent()],
      checkpoint,
      unit: reviewUnit('unit-one'),
      primaryProvider: 'codex',
      primaryModel: 'codex-model',
      fallbackProvider: 'kimi',
      fallbackModels: { kimi: 'kimi-model' },
    })).rejects.toThrow(/refusal fallback is not pinned/u);
    expect(providerCalls).toBe(0);
  });
});
