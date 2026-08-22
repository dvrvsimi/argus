import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { formatPriorRoundContext } from '../../src/agents/hunters.js';
import { buildLaneCoverageMatrix, repairLaneNames } from '../../src/metrics/lane-coverage.js';
import { codexIdleTimeoutMsForCall, codexTimeoutMsForCall } from '../../src/providers/codex.js';
import { buildPromptManifest } from '../../src/providers/prompt-manifest.js';
import { reduceTraceForDiagnostics } from '../../src/trace/reducer.js';
import { Tracer } from '../../src/trace/tracer.js';
import { validateSourcePremises } from '../../src/verify/source-premises.js';

describe('strengthening priorities', () => {
  let tempRoot: string | undefined;

  afterEach(async () => {
    if (tempRoot) await rm(tempRoot, { recursive: true, force: true });
    tempRoot = undefined;
  });

  it('builds content-free stable prompt manifests', () => {
    const sentinel = 'SYNTHETIC_PRIVATE_SOURCE_SENTINEL';
    const first = buildPromptManifest({
      prompt: sentinel,
      systemPrompt: 'system',
      outputSchema: { type: 'object' },
      promptComponents: { source_bundle: sentinel },
    });
    const second = buildPromptManifest({
      prompt: sentinel,
      systemPrompt: 'system',
      outputSchema: { type: 'object' },
      promptComponents: { source_bundle: sentinel },
    });
    expect(first).toEqual(second);
    expect(JSON.stringify(first)).not.toContain(sentinel);
    expect(first.components['declared:source_bundle'].bytes).toBe(Buffer.byteLength(sentinel));
  });

  it('uses bounded Codex startup and role-aware hard ceilings', () => {
    expect(codexIdleTimeoutMsForCall('hunter_access-control_round1_b0')).toBe(6 * 60_000);
    expect(codexTimeoutMsForCall('hunter_access-control_round1_b0')).toBe(10 * 60_000);
    expect(codexTimeoutMsForCall('hunter_chain-hunter_meta_b0')).toBe(15 * 60_000);
    expect(codexTimeoutMsForCall('falsify_F-1')).toBe(15 * 60_000);
  });

  it('separates raw output from trace attributes behind a hash reference', async () => {
    tempRoot = await mkdtemp(join(tmpdir(), 'argus-trace-containment-'));
    const tracePath = join(tempRoot, 'audit.trace.json');
    const rawPath = join(tempRoot, 'audit.raw-provider-output.json');
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'synthetic');
    const raw = 'SYNTHETIC_RAW_MODEL_OUTPUT';
    const ref = tracer.captureRawArtifact(raw);
    tracer.endSpan(root, { raw_output_ref: ref });
    await tracer.flush(tracePath, false, rawPath);

    const traceText = await readFile(tracePath, 'utf8');
    const rawText = await readFile(rawPath, 'utf8');
    expect(traceText).not.toContain(raw);
    expect(traceText).toContain(ref.sha256);
    expect(rawText).toContain(raw);
  });

  it('reduces traces without returning raw or error prose', () => {
    const reduced = reduceTraceForDiagnostics({
      spans_flat: [{
        id: 'span-1',
        type: 'agent_call',
        name: 'hunter_test_round1_b0',
        duration_ms: 12,
        attributes: {
          prompt_manifest_id: 'manifest-1',
          raw_output: 'SYNTHETIC_RAW',
          error: 'SYNTHETIC_ERROR_PROSE',
        },
      }],
    });
    const serialized = JSON.stringify(reduced);
    expect(serialized).toContain('manifest-1');
    expect(serialized).not.toContain('SYNTHETIC_RAW');
    expect(serialized).not.toContain('SYNTHETIC_ERROR_PROSE');
  });

  it('validates exact source, declaration, guard, call, and state premises', () => {
    const content = [
      'contract Vault {',
      'uint256 constant LIMIT = 0;',
      'function withdraw() external onlyOwner {',
      'require(paused == false);',
      'balance = balance - 1;',
      'sendAsset();',
      '}',
      '}',
    ].join('\n');
    const graph = {
      edges: [{ caller: { file: 'Vault.sol', function: 'withdraw', line: 6 }, callee: 'sendAsset', type: 'internal' as const }],
      stateAccesses: [{ file: 'Vault.sol', function: 'withdraw', line: 5, state: 'balance', accessType: 'write' as const }],
      functions: [],
      guards: [{ file: 'Vault.sol', function: 'withdraw', line: 4, condition: 'paused == false', protectedRange: [4, 6] as [number, number] }],
    };
    const result = validateSourcePremises([
      { kind: 'source-span', file: 'Vault.sol', line: 3, endLine: 6, subject: 'withdraw', expectation: 'present', snippet: 'function withdraw() external onlyOwner {' },
      { kind: 'declaration-value', file: 'Vault.sol', line: 1, endLine: 2, subject: 'LIMIT', expectation: 'equals', expectedValue: '0' },
      { kind: 'guard-presence', file: 'Vault.sol', line: 3, endLine: 6, subject: 'paused == false', expectation: 'present' },
      { kind: 'call-edge', file: 'Vault.sol', line: 3, endLine: 6, subject: 'withdraw', expectation: 'present', expectedValue: 'sendAsset' },
      { kind: 'state-access', file: 'Vault.sol', line: 3, endLine: 6, subject: 'balance', expectation: 'write' },
    ], new Map([['Vault.sol', content]]), graph);
    expect(result.verdict).toBe('verified');

    const contradicted = validateSourcePremises([
      { kind: 'declaration-value', file: 'Vault.sol', line: 1, endLine: 2, subject: 'LIMIT', expectation: 'equals', expectedValue: '1' },
    ], new Map([['Vault.sol', content]]), graph);
    expect(contradicted.verdict).toBe('contradicted');

    const missingGraphEdge = validateSourcePremises([
      { kind: 'call-edge', file: 'Vault.sol', line: 3, endLine: 6, subject: 'withdraw', expectation: 'present', expectedValue: 'unknownCall' },
    ], new Map([['Vault.sol', content]]), graph);
    expect(missingGraphEdge.verdict).toBe('unresolved');
  });

  it('compacts prior candidates while retaining source premise identities', () => {
    const long = 'x'.repeat(800);
    const rendered = formatPriorRoundContext([], [], [{
      id: 'C-1', type: 'logic', status: 'unproven', severityGuess: 'high',
      file: 'Vault.sol', function: 'withdraw', lines: [10, 12],
      hypothesis: long, evidence: long, nextProbe: long,
      sourcePremises: [{ kind: 'guard-presence', file: 'Vault.sol', line: 10, endLine: 12, subject: 'onlyOwner', expectation: 'absent' }],
    }], 1);
    expect(rendered).toContain('<source_premise');
    expect(rendered).toContain('lines="10-12"');
    expect(rendered.length).toBeLessThan(1_500);
  });

  it('repairs only lanes missed by every independent arm', () => {
    const matrix = buildLaneCoverageMatrix([
      {
        armId: 'codex', kind: 'provider', sourceBundleSha256: 'bundle-1', hunterRuns: [{
          hunter: 'access-control', round: 2, batch: 0, model: 'gpt', findingsCount: 0,
          candidatesCount: 0, rejectionsCount: 0, costUsd: 0, durationMs: 1,
          effort: 'high', outputStatus: 'policy-refusal', callName: 'hunter_access-control_round2_b0',
        }],
      },
      {
        armId: 'kimi', kind: 'provider', sourceBundleSha256: 'bundle-1', hunterRuns: [{
          hunter: 'access-control', round: 2, batch: 0, model: 'k', findingsCount: 0,
          candidatesCount: 1, rejectionsCount: 0, costUsd: 0, durationMs: 1,
          effort: 'high', outputStatus: 'ok', callName: 'hunter_access-control_round2_b0',
        }],
      },
    ], ['hunter_proxy-upgrade_round3_b0']);
    expect(matrix.find((row) => row.callName === 'hunter_access-control_round2_b0')?.repairRequired).toBe(false);
    expect(repairLaneNames(matrix)).toEqual(['hunter_proxy-upgrade_round3_b0']);
  });

  it('refuses to compare arms built from different source bundles', () => {
    expect(() => buildLaneCoverageMatrix([
      { armId: 'codex', kind: 'provider', sourceBundleSha256: 'bundle-a', hunterRuns: [] },
      { armId: 'kimi', kind: 'provider', sourceBundleSha256: 'bundle-b', hunterRuns: [] },
    ])).toThrow(/same sealed source-bundle identity/u);
  });
});
