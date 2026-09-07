import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCoordinator } from '../../src/agents/coordinator.js';
import type { PromptSourceRange } from '../../src/agents/hunters.js';
import type { AgentCallOptions } from '../../src/engine/sdk-client.js';
import type { AuditContext } from '../../src/types/index.js';
import type { Tracer } from '../../src/trace/tracer.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';
import { buildAuditReportV3, deriveAuditCoverage, parseAuditReportV3 } from '../../src/report/schema-v3.js';
import { MAX_BUDGET_DELIVERED_INTERVALS } from '../../src/context/protocol-context-router.js';

const boundary = vi.hoisted(() => ({ transport: vi.fn(), readPrompt: vi.fn(), preview: vi.fn(), prefixBytes: 127 }));
vi.mock('../../src/engine/sdk-client.js', async (original) => ({
  ...await original<typeof import('../../src/engine/sdk-client.js')>(),
  agentCallAuto: boundary.transport,
  previewAgentCallRoutes: boundary.preview,
  agentCallSystemPrefixBytes: async () => boundary.prefixBytes,
  resolveModelForRole: () => 'gpt-5',
}));
vi.mock('../../src/providers/index.js', async (original) => ({
  ...await original<typeof import('../../src/providers/index.js')>(),
  getRouter: () => ({ getProviderForRole: () => ({ name: 'openai' }) }),
}));
vi.mock('fs/promises', async (original) => ({
  ...await original<typeof import('fs/promises')>(), readFile: boundary.readPrompt,
}));

// Only roots created by this test workflow are disposable.
const disposableRoots: string[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  boundary.transport.mockReset();
  boundary.preview.mockReset();
  boundary.readPrompt.mockReset();
  for (const root of disposableRoots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('projected coordinator scheduling integration', () => {
  it.each(['capacity', 'invalid-metadata'] as const)(
    'preserves ordinary, meta and targeted output after local coverage %s failure', async (failureMode) => {
    const root = await mkdtemp(join(tmpdir(), 'argus-coordinator-accounting-'));
    disposableRoots.push(root);
    const auditId = randomUUID();
    const path = 'Synthetic.sol';
    const source = ['contract Synthetic {', '  uint256 syntheticSlot;',
      '  function weak() external { syntheticSlot = 1; }',
      '  function strong() external { syntheticSlot = 2; }', '}'].join('\n');
    await writeFile(join(root, path), source, { flag: 'wx' });
    const sourceSha256 = createHash('sha256').update(source).digest('hex');
    const weak = { id: 'Synthetic::weak()', file: path, contract: 'Synthetic', name: 'weak',
      kind: 'function' as const, visibility: 'external' as const, line: 3,
      sourceRange: { startLine: 3, endLine: 3, extractor: 'fallback' as const } };
    const strong = { ...weak, id: 'Synthetic::strong()', name: 'strong', line: 4,
      sourceRange: { startLine: 4, endLine: 4, extractor: 'fallback' as const } };
    const context: AuditContext = {
      auditId, targetDir: root, repoPath: root, sourceCode: source,
      files: [{ path, content: source, chars: source.length }],
      profile: { chain: 'evm', language: 'solidity', entryPoints: [], externalIntegrations: [],
        accessControlModel: { type: 'none' }, upgradeability: { upgradeable: false }, riskIndicators: [],
        securityMechanisms: { reentrancyGuard: false, pausable: false, rateLimit: false, slippageProtection: false } },
      recon: { chain: 'evm', language: 'solidity', framework: 'synthetic', programs: [],
        hunters: ['access-control', 'adversarial'], hunterSelectionMode: 'strict' },
      protocolMatch: {
        entry: { id: `synthetic-${auditId}`, displayName: 'Synthetic accounting fixture', type: 'synthetic', fingerprint: {},
          trustModel: 'Synthetic local-only context.', invariants: [], auditorHeuristics: [], historicalExploitClasses: [], notABug: [] },
        genericEntry: null, confidence: 1, matchReason: 'fresh synthetic fixture', relevantExploits: [],
        overflowChecksEnabled: null, readmeSnippet: '',
      },
      relationalAvailable: true,
      relationalGraph: { nodes: new Map([[weak.id, weak], [strong.id, strong]]), edges: [], extractor: 'fallback' },
      guardAsymmetryLeads: [{ sinkKind: 'slot', sinkId: 'Synthetic::syntheticSlot', sinkName: 'syntheticSlot',
        weak: { ...weak, guards: [] }, strong: { ...strong, guards: ['synthetic-control'] },
        missingGuards: ['synthetic-control'], score: 0.9, rationale: 'Synthetic task-generation fixture.' }],
    };
    boundary.preview.mockReturnValue([{ provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true }]);
    boundary.readPrompt.mockImplementation(async (promptPath: unknown) => {
      if (typeof promptPath !== 'string' || !promptPath.includes('/src/prompts/') || !promptPath.endsWith('.md')) {
        throw new Error('unexpected filesystem read at synthetic prompt boundary');
      }
      return 'Synthetic role prompt. Return the requested JSON shape.';
    });
    let seeded = false;
    const sentinel = 'SYNTHETIC_ACCOUNTING_ERROR_MUST_NOT_ESCAPE';
    const calls: string[] = [];
    boundary.transport.mockImplementation(async (call: AgentCallOptions) => {
      const tracker = context.protocolContextRouting!.tracker;
      if (!seeded) {
        if (failureMode === 'capacity') {
          // Exercise the real global interval cap via its public API. Distinct
          // synthetic lane families cannot merge away the saturated entries.
          for (let index = 0; index < MAX_BUDGET_DELIVERED_INTERVALS; index++) {
            tracker.recordBudgetWorkDelivered({ taskId: `synthetic-${index}`, lane: `synthetic-fill-${index}`,
              file: path, sourceSha256, startLine: 1, endLine: 5,
              startOffset: 0, endOffset: source.length, totalSourceChars: source.length });
          }
        } else {
          vi.spyOn(tracker, 'recordBudgetWorkDelivered').mockImplementation(() => { throw new Error(sentinel); });
        }
        seeded = true;
      }
      calls.push(call.callName);
      return { text: JSON.stringify({
        findings: [{ id: `finding-${call.callName}`, type: 'synthetic-output-preservation', severity: 'low',
          location: { file: path, function: 'weak', line: 3, endLine: 3 },
          evidence: { description: 'Synthetic finding produced by this test invocation.', codeSnippet: 'syntheticSlot = 1;' },
          recommendation: 'Synthetic recommendation.' }],
        candidates: [{ id: `candidate-${call.callName}`, type: 'synthetic-output-preservation', status: 'unproven',
          location: { file: path, function: 'strong', line: 4, endLine: 4 },
          hypothesis: 'Synthetic candidate produced by this test invocation.', evidence: 'Synthetic evidence.',
          nextProbe: 'Synthetic local check.', sourcePremises: [] }],
      }), toolCalls: [], costUsd: 0.125, usage: { input_tokens: 1, output_tokens: 1 },
      durationMs: 1, sessionId: null, stopReason: 'stop', numTurns: 1 };
    });
    vi.stubEnv('ARGUS_HUNTER_SCOPE_LOG_FILES', '0');
    vi.stubEnv('ARGUS_BREAK_ON_BARREN_ROUND1', '0');
    vi.stubEnv('ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES', '0');
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let spanCounter = 0;
    const tracer = { startSpan: vi.fn(() => `synthetic-${++spanCounter}`), endSpan: vi.fn(),
      captureRawArtifact: vi.fn(() => null) } as unknown as Tracer;
    const result = await runWithAuditRuntimeState({ auditId, routerEnabled: true, attemptLedger: null }, () =>
      runCoordinator(context, tracer, 'synthetic-parent', { protocolContextMode: 'projected', effortProfile: 'balanced' }));

    expect(calls.some((name) => name.startsWith('targeted_'))).toBe(true);
    expect(calls.some((name) => name.startsWith('hunter_access-control_round1_'))).toBe(true);
    expect(calls.some((name) => name.startsWith('hunter_adversarial_meta_'))).toBe(true);
    expect(result.targetedDiscoveryTasks.length).toBeGreaterThan(0);
    expect(result.hunterResults).toHaveLength(calls.length);
    for (const run of result.hunterResults) {
      expect(run).toMatchObject({ outputStatus: 'ok', findingsCount: 1, candidatesCount: 1, costUsd: 0.125 });
      expect(run.failureKind).toBeUndefined();
    }
    expect(result.totalFindingsRaw).toBe(calls.length);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.candidates.length).toBeGreaterThan(0);
    expect(result.hunterOutputIssues).toEqual([]);
    expect(result.totalCostUsd).toBe(calls.length * 0.125);
    const routing = context.protocolContextRouting!.tracker.coverage();
    const accountingFailure = failureMode === 'capacity'
      ? { code: 'capacity-exceeded', resource: 'delivered-source-intervals', limit: MAX_BUDGET_DELIVERED_INTERVALS }
      : { code: 'invalid-metadata', resource: 'delivered-source-intervals' };
    expect(routing).toMatchObject({ accountingFailures: [accountingFailure] });
    const coverage = deriveAuditCoverage({ findings: [], protocolContextRoutingExpected: true, protocolContextRouting: routing });
    const report = parseAuditReportV3(buildAuditReportV3({ auditId, target: root,
      timestamp: new Date().toISOString(), protocolContextMode: 'projected', coverage, findings: [], body: {},
      scopeResolution: { source: 'synthetic', platform: 'unknown', explicit: true, declaration_kind: 'caller-globs',
        in_scope: [path], out_of_scope: [], evidence_files: [], diagnostics: [] },
    }));
    expect(report.coverage.gaps).toContainEqual(expect.objectContaining({
      code: 'protocol-context-accounting-failed', phase: 'hunt', blocking: true,
    }));
    expect(report.coverage.protocolContext).toMatchObject({ accountingFailures: [accountingFailure] });
    expect(JSON.stringify({ result, report, spans: vi.mocked(tracer.endSpan).mock.calls })).not.toContain(sentinel);
  }, 30_000);

  it('splits oversized current source before ordinary/meta transport and roundtrips admitted budgets into report coverage', async () => {
    const root = await mkdtemp(join(tmpdir(), 'argus-projected-coordinator-'));
    disposableRoots.push(root);
    const auditId = randomUUID();
    const source = `contract Synthetic {\n${Array.from({ length: 24_000 }, (_, index) =>
      `  uint256 syntheticSlot${String(index).padStart(5, '0')};`).join('\n')}\n}\n`;
    const path = 'Synthetic.sol';
    await writeFile(join(root, path), source, { flag: 'wx' });
    const sourceSha256 = createHash('sha256').update(source).digest('hex');
    const context: AuditContext = {
      auditId, targetDir: root, repoPath: root, sourceCode: source,
      files: [{ path, content: source, chars: source.length }],
      profile: { chain: 'evm', language: 'solidity', entryPoints: [], externalIntegrations: [],
        accessControlModel: { type: 'none' }, upgradeability: { upgradeable: false }, riskIndicators: [],
        securityMechanisms: { reentrancyGuard: false, pausable: false, rateLimit: false, slippageProtection: false } },
      recon: { chain: 'evm', language: 'solidity', framework: 'synthetic', programs: [],
        hunters: ['access-control', 'adversarial'], hunterSelectionMode: 'strict' },
      protocolMatch: {
        entry: { id: `synthetic-${auditId}`, displayName: 'Synthetic scheduling fixture', type: 'synthetic', fingerprint: {},
          trustModel: 'Synthetic local-only scheduling context.', invariants: [], auditorHeuristics: [], historicalExploitClasses: [], notABug: [] },
        genericEntry: null, confidence: 1, matchReason: 'fresh synthetic fixture', relevantExploits: [],
        overflowChecksEnabled: null, readmeSnippet: '',
      },
      relationalAvailable: true,
      relationalGraph: { nodes: new Map([['Synthetic', {
        id: 'Synthetic', file: path, contract: 'Synthetic', name: 'Synthetic', kind: 'contract', line: 1,
      }]]), edges: [], extractor: 'fallback' },
    };
    const captured: Array<{ callName: string; sourceRange: PromptSourceRange }> = [];
    boundary.preview.mockReturnValue([{ provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true }]);
    boundary.readPrompt.mockImplementation(async (promptPath: unknown) => {
      if (typeof promptPath !== 'string' || !promptPath.includes('/src/prompts/') || !promptPath.endsWith('.md')) {
        throw new Error('unexpected filesystem read at synthetic prompt boundary');
      }
      return 'Synthetic role prompt. Return the requested JSON shape.';
    });
    boundary.transport.mockImplementation(async (call: AgentCallOptions) => {
      // This assertion runs at the transport boundary, not after scheduling:
      // the real planner must already have sliced and admitted this request.
      const manifest = context.protocolContextRouting!.tracker.coverage().projections
        .find((projection) => projection.callName === call.callName)?.manifest;
      expect(manifest?.promptBudget).toMatchObject({ admitted: true, admissionTargetTokens: 160_000,
        policy: { provider: 'openai', model: 'gpt-5', outputReserveSource: 'model-maximum' } });
      expect(manifest!.promptBudget!.estimatedTokens).toBeLessThanOrEqual(160_000);
      expect(manifest!.promptBudget!.components).toContainEqual({ name: 'engine_system_prefix',
        contentClass: 'prose-xml', bytes: boundary.prefixBytes });
      expect(call.cwd).toBe(root);
      const bundle = call.promptComponents?.source_bundle ?? '';
      expect(bundle.includes(source)).toBe(false);
      const identities = [...bundle.matchAll(/Source slice identity: ([^\n]+)/gu)];
      expect(identities).toHaveLength(1);
      const sourceRange = JSON.parse(identities[0][1]) as PromptSourceRange;
      expect(sourceRange.sourceSha256).toBe(sourceSha256);
      expect(sourceRange.totalSourceChars).toBe(source.length);
      expect(sourceRange.endOffset - sourceRange.startOffset).toBeLessThan(source.length);
      expect(sourceRange.endOffset).toBeGreaterThan(sourceRange.startOffset);
      captured.push({ callName: call.callName, sourceRange });
      return { text: JSON.stringify({ findings: [], candidates: [] }), toolCalls: [], costUsd: 0,
        usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 1, sessionId: null, stopReason: 'stop', numTurns: 1 };
    });
    vi.stubEnv('ARGUS_HUNTER_SCOPE_LOG_FILES', '0');
    vi.stubEnv('ARGUS_BREAK_ON_BARREN_ROUND1', '0');
    vi.stubEnv('ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES', '0');
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let spanCounter = 0;
    const tracer = { startSpan: vi.fn(() => `synthetic-${++spanCounter}`), endSpan: vi.fn(),
      captureRawArtifact: vi.fn(() => null) } as unknown as Tracer;

    const result = await runWithAuditRuntimeState({ auditId, routerEnabled: true, attemptLedger: null }, () =>
      runCoordinator(context, tracer, 'synthetic-parent', { protocolContextMode: 'projected', effortProfile: 'balanced' }));

    expect(source.length / 3).toBeGreaterThan(160_000);
    expect(result.hunterOutputIssues).toEqual([]);
    expect(result.targetedDiscoveryTasks).toEqual([]);
    expect(result.hunterResults.length).toBe(captured.length);
    expect(boundary.transport).toHaveBeenCalledTimes(captured.length);
    // Full original offset coverage must survive both delivery routes.
    for (const lane of ['hunter_access-control_round1_', 'hunter_adversarial_meta_']) {
      const ranges = captured.filter(({ callName }) => callName.startsWith(lane)).map(({ sourceRange }) => sourceRange)
        .sort((left, right) => left.startOffset - right.startOffset);
      expect(ranges.length).toBeGreaterThan(1);
      let end = 0;
      for (const range of ranges) {
        expect(range.startOffset).toBe(end);
        end = range.endOffset;
      }
      expect(end).toBe(source.length);
    }

    const routing = context.protocolContextRouting!.tracker.coverage();
    expect(routing.budgetBlockedWork ?? []).toEqual([]);
    expect(routing.projections).toHaveLength(captured.length);
    expect(routing.projections.some(({ manifest }) => manifest.promptBudget!.estimatedTokens > 80_000)).toBe(true);
    expect(routing.promptBudget).toMatchObject({ admissionTargetTokens: 160_000,
      policies: [expect.objectContaining({ provider: 'openai', model: 'gpt-5' })] });
    const coverage = deriveAuditCoverage({ findings: [], protocolContextRoutingExpected: true, protocolContextRouting: routing });
    const report = parseAuditReportV3(buildAuditReportV3({ auditId, target: root,
      timestamp: new Date().toISOString(), protocolContextMode: 'projected',
      scopeResolution: { source: 'synthetic', platform: 'unknown', explicit: true, declaration_kind: 'caller-globs',
        in_scope: [path], out_of_scope: [], evidence_files: [], diagnostics: [] },
      coverage, findings: [], body: {},
    }));
    expect(report.audit_id).toBe(auditId);
    expect(report.coverage.protocolContext?.promptBudget).toEqual(routing.promptBudget);
    expect(report.coverage.protocolContext?.projections).toEqual(routing.projections);
    expect(boundary.readPrompt).toHaveBeenCalledTimes(2);
    expect(boundary.preview).toHaveBeenCalled();
  }, 30_000);
});
