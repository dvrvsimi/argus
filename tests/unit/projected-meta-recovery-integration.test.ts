import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCoordinator } from '../../src/agents/coordinator.js';
import type { AgentCallOptions } from '../../src/engine/sdk-client.js';
import type { AuditContext } from '../../src/types/index.js';
import type { Tracer } from '../../src/trace/tracer.js';
import type { BudgetBlockedSourceWork } from '../../src/context/protocol-context-router.js';
import type { PromptSourceRange } from '../../src/agents/hunters.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';

const boundary = vi.hoisted(() => ({ transport: vi.fn(), readPrompt: vi.fn(), preview: vi.fn() }));
vi.mock('../../src/engine/sdk-client.js', async (original) => ({
  ...await original<typeof import('../../src/engine/sdk-client.js')>(),
  agentCallAuto: boundary.transport, previewAgentCallRoutes: boundary.preview,
  agentCallSystemPrefixBytes: async () => 127, resolveModelForRole: () => 'gpt-5',
}));
vi.mock('../../src/providers/index.js', async (original) => ({
  ...await original<typeof import('../../src/providers/index.js')>(),
  getRouter: () => ({ getProviderForRole: () => ({ name: 'openai' }) }),
}));
vi.mock('fs/promises', async (original) => ({
  ...await original<typeof import('fs/promises')>(), readFile: boundary.readPrompt,
}));

// Only fresh roots owned by this synthetic test workflow are disposable.
const disposableRoots: string[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  boundary.transport.mockReset();
  boundary.readPrompt.mockReset();
  boundary.preview.mockReset();
  for (const root of disposableRoots.splice(0)) await rm(root, { recursive: true, force: true });
});

async function runFixture(changed: boolean, largeSource = false, fallback = false) {
  const root = await mkdtemp(join(tmpdir(), 'argus-meta-work-recovery-'));
  disposableRoots.push(root);
  const auditId = randomUUID();
  const path = 'Synthetic.sol';
  const source = largeSource ? `contract Synthetic {${'x'.repeat(4_000_000)}}` : 'contract Synthetic {}';
  const context: AuditContext = {
    auditId, targetDir: root, repoPath: root, sourceCode: source,
    files: [{ path, content: source, chars: source.length }],
    profile: { chain: 'evm', language: 'solidity', entryPoints: [], externalIntegrations: [],
      accessControlModel: { type: 'none' }, upgradeability: { upgradeable: false }, riskIndicators: [],
      securityMechanisms: { reentrancyGuard: false, pausable: false, rateLimit: false, slippageProtection: false } },
    recon: { chain: 'evm', language: 'solidity', framework: 'synthetic', programs: [],
      hunters: ['access-control', 'slot-graph', 'adversarial'], hunterSelectionMode: 'strict' },
    protocolMatch: {
      entry: { id: `synthetic-${auditId}`, displayName: 'Synthetic meta recovery', type: 'synthetic', fingerprint: {},
        trustModel: 'Synthetic local context.', invariants: [], auditorHeuristics: [], historicalExploitClasses: [], notABug: [],
        specificChecks: [{ id: 'SYN-CHECK', title: 'Synthetic complete-source check', check: 'Inspect the complete source.', targetFiles: [path] }],
        hunterAssignments: [{ hunter: 'adversarial', goal: 'Synthetic check.', checkIds: ['SYN-CHECK'] }],
      },
      genericEntry: null, confidence: 1, matchReason: 'fresh synthetic fixture', relevantExploits: [],
      overflowChecksEnabled: null, readmeSnippet: '',
    },
    relationalAvailable: true,
    relationalGraph: { nodes: new Map([['Synthetic', {
      id: 'Synthetic', file: path, contract: 'Synthetic', name: 'Synthetic', kind: 'contract', line: 1,
    }]]), edges: [], extractor: 'fallback' },
  };
  if (fallback) {
    context.recon.hunters = ['access-control', 'chain-hunter'];
    context.recon.hunterSelectionMode = 'guided';
    context.relationalAvailable = false;
    delete context.relationalGraph;
    context.surfaceContext = { surfaceFamilies: [], evidenceClassesPresent: ['implementation'],
      scopeSufficiency: 'implementation-bearing', notes: [], explicitScope: true };
    context.protocolMatch!.entry.specificChecks = [];
    context.protocolMatch!.entry.hunterAssignments = [];
  }
  const candidate = (index: number, compact: boolean) => ({
    id: `${compact ? 'wave' : 'initial'}-${index}`, type: 'synthetic', status: 'needs-context',
    severityGuess: compact ? 'critical' : 'medium', location: { file: path },
    hypothesis: `${index} ${compact ? 'synthetic' : 'h'.repeat(240)}`,
    evidence: compact ? 'synthetic' : 'e'.repeat(240), nextProbe: compact ? 'synthetic' : 'p'.repeat(180),
    ...(compact ? {} : { rootCause: 'r'.repeat(160), invariant: 'i'.repeat(160),
      falsificationCondition: 'f'.repeat(160), runtimeDependency: 'd'.repeat(160), blocker: 'b'.repeat(160) }),
  });
  let beforeWave: BudgetBlockedSourceWork[] = [];
  const calls: string[] = [];
  const deliveredRanges: PromptSourceRange[] = [];
  boundary.preview.mockReturnValue([{ provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true }]);
  boundary.readPrompt.mockImplementation(async (promptPath: unknown) => {
    if (typeof promptPath !== 'string' || !promptPath.includes('/src/prompts/') || !promptPath.endsWith('.md')) {
      throw new Error('unexpected read at synthetic prompt boundary');
    }
    return promptPath.includes('adversarial') ? 'S'.repeat(largeSource ? 550_000 : 575_000) : 'Synthetic role prompt.';
  });
  boundary.transport.mockImplementation(async (call: AgentCallOptions) => {
    calls.push(call.callName);
    let candidates: ReturnType<typeof candidate>[] = [];
    if (!fallback && call.callName === 'hunter_access-control_round1_b0') candidates = Array.from({ length: 24 }, (_, index) => candidate(index, false));
    if (call.callName.startsWith('hunter_slot-graph_meta_')) {
      beforeWave = context.protocolContextRouting!.tracker.coverage().budgetBlockedWork ?? [];
      if (changed && call.callName.endsWith('_b0')) candidates = Array.from({ length: 24 }, (_, index) => candidate(index, true));
    }
    if (call.callName.startsWith('hunter_adversarial_meta_')) {
      const projection = context.protocolContextRouting!.tracker.coverage().projections.find(({ callName }) => callName === call.callName);
      expect(projection?.manifest.promptBudget?.admitted).toBe(true);
      const bundle = call.promptComponents?.source_bundle ?? '';
      if (largeSource) {
        const identities = [...bundle.matchAll(/Source slice identity: ([^\n]+)/gu)];
        expect(identities).toHaveLength(1);
        deliveredRanges.push(JSON.parse(identities[0][1]) as PromptSourceRange);
      } else expect(bundle).toContain(source);
      const check = context.protocolContextRouting!.catalog.units.find((unit) => unit.kind === 'specific-check' && unit.claimIds.includes('SYN-CHECK'));
      expect(projection?.manifest.selected.some((unit) => unit.unitId === check?.id)).toBe(!largeSource);
    }
    if (fallback && call.callName.startsWith('hunter_chain-hunter_meta_')) {
      expect(call.promptComponents?.source_bundle).toContain(source);
      expect(call.promptComponents?.prior_context).not.toContain('<candidate_ledger');
    }
    return { text: JSON.stringify({ findings: [], candidates }), toolCalls: [], costUsd: 0,
      usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 1, sessionId: null, stopReason: 'stop', numTurns: 1 };
  });
  vi.stubEnv('ARGUS_HUNTER_SCOPE_LOG_FILES', '0');
  vi.stubEnv('ARGUS_BREAK_ON_BARREN_ROUND1', fallback ? '1' : '0');
  vi.stubEnv('ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES', '0');
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'log').mockImplementation(() => {});
  let spanCounter = 0;
  const tracer = { startSpan: vi.fn(() => `synthetic-${++spanCounter}`), endSpan: vi.fn(), captureRawArtifact: vi.fn(() => null) } as unknown as Tracer;
  const result = await runWithAuditRuntimeState({ auditId, routerEnabled: true, attemptLedger: null }, () =>
    runCoordinator(context, tracer, 'synthetic-parent', { protocolContextMode: 'projected', effortProfile: 'balanced' }));
  return { result, calls, beforeWave, deliveredRanges, sourceLength: source.length,
    phases: vi.mocked(tracer.startSpan).mock.calls.map((args) => args[1]),
    checkUnitId: context.protocolContextRouting!.catalog.units.find((unit) => unit.kind === 'specific-check' && unit.claimIds.includes('SYN-CHECK'))?.id,
    routing: context.protocolContextRouting!.tracker.coverage() };
}

describe('meta-wave original work recovery', () => {
  it('reconsiders blocked original source and complete checks after actual wave-one context changes', async () => {
    const { result, calls, beforeWave, routing } = await runFixture(true);
    expect(beforeWave.some((work) => work.lane === 'meta-adversarial')).toBe(true);
    expect(beforeWave.some((work) => work.reason === 'specific-check-bundle-too-large')).toBe(true);
    expect(calls.filter((call) => call.startsWith('hunter_adversarial_meta_'))).toHaveLength(1);
    expect(new Set(calls).size).toBe(calls.length);
    expect(result.hunterOutputIssues).toEqual([]);
    expect(routing.budgetBlockedWork ?? []).toEqual([]);
  }, 30_000);

  it('does not dispatch unchanged blocked work or duplicate its diagnostic', async () => {
    const { calls, beforeWave, routing } = await runFixture(false);
    expect(beforeWave.some((work) => work.lane === 'meta-adversarial')).toBe(true);
    expect(calls.filter((call) => call.startsWith('hunter_adversarial_meta_'))).toEqual([]);
    expect(routing.budgetBlockedWork).toEqual(beforeWave);
  }, 30_000);

  it('recovers split-cap residual source without treating fragments as a complete check bundle', async () => {
    const { result, calls, beforeWave, deliveredRanges, sourceLength, checkUnitId, routing } = await runFixture(true, true);
    expect(beforeWave.some((work) => work.lane === 'meta-adversarial' && work.reason === 'source-unit-too-large')).toBe(true);
    expect(deliveredRanges.length).toBeGreaterThan(1);
    expect(deliveredRanges.length).toBeLessThanOrEqual(256);
    let end = 0;
    for (const range of deliveredRanges.sort((a, b) => a.startOffset - b.startOffset)) {
      expect(range.startOffset).toBe(end);
      expect(range.totalSourceChars).toBe(sourceLength);
      end = range.endOffset;
    }
    expect(end).toBe(sourceLength);
    expect(new Set(calls).size).toBe(calls.length);
    expect(result.hunterResults.filter((result) => result.error).map((result) => result.error).slice(0, 1)).toEqual([]);
    expect(result.hunterOutputIssues).toEqual([]);
    expect(routing.budgetBlockedWork?.some((work) => work.lane === 'meta-adversarial')).toBe(false);
    // This bundle exceeded the initial character bound and was never planned;
    // fragment delivery must leave the catalog check explicitly undelivered.
    expect(checkUnitId).toBeDefined();
    expect(routing.units.find((unit) => unit.unitId === checkUnitId)).toMatchObject({ disposition: 'never-routed', deliveredCallNames: [] });
  }, 30_000);

  it('admits the original work in the real fallback branch using its empty prior payload', async () => {
    const { result, calls, phases, routing } = await runFixture(false, false, true);
    expect(phases).toContain('hunt_meta_fallback');
    expect(calls.filter((call) => call.startsWith('hunter_chain-hunter_meta_'))).toHaveLength(1);
    expect(new Set(calls).size).toBe(calls.length);
    expect(result.hunterOutputIssues).toEqual([]);
    expect(routing.budgetBlockedWork ?? []).toEqual([]);
  }, 30_000);
});
