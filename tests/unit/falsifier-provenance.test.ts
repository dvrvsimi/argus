import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../src/engine/sdk-client.js', () => ({
  agentCallAuto: vi.fn(async () => ({ text: JSON.stringify({ verdict: 'needs-context', notes: 'Synthetic offline review requires context.' }) })),
  resolveModelForRole: () => 'synthetic-offline',
  DEFAULT_EFFORT: { falsifier: 'low' },
}));

import { agentCallAuto } from '../../src/engine/sdk-client.js';
import type { FindingV2 } from '../../src/types/index.js';
import type { RepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import { Tracer } from '../../src/trace/tracer.js';
import { falsifyFinding, type FalsificationContext } from '../../src/verify/falsifier.js';
import { isBindingFresh, reduceFindingEvidence } from '../../src/verify/evidence-ledger.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';

const disposableRoots: string[] = [];
afterEach(async () => {
  vi.clearAllMocks();
  for (const root of disposableRoots.splice(0)) await rm(root, { recursive: true, force: true });
});

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'argus-falsifier-provenance-'));
  disposableRoots.push(root);
  const source = 'contract Synthetic {\n  function selected() external {}\n}';
  const finding: FindingV2 = {
    id: randomUUID(), audit_id: randomUUID(), trace_id: '', type: 'integer-underflow', perspective: 'synthetic',
    severity: 'medium', confidence: 0.5, chain: 'evm', file: 'src/Synthetic.sol', lines: [2, 2],
    function: 'selected', codeSnippet: 'function selected() external {}',
    description: 'Synthetic bounded candidate requires verification.', brokenAssumption: 'Synthetic invariant needs verification.',
    exploitScenario: ['Synthetic local fixture produces an unexpected result.'], prerequisites: [], recommendation: '', references: [], validated: false, excluded: false,
  };
  const accessPolicy: RepositoryAccessPolicy = {
    root, primary: new Set([finding.file]), evidence: new Set(), excluded: new Set(),
    scoped: true, scopeSource: 'synthetic-explicit-scope', scopeKind: 'caller-file',
  };
  const ctx: FalsificationContext = { accessPolicy, fileContentMap: new Map([[finding.file, source]]) };
  const tracer = new Tracer();
  const span = tracer.startSpan('audit', finding.audit_id);
  return { finding, source, ctx, tracer, span };
}

describe('falsification current-source provenance', () => {
  it.each([false, true])('clears old provenance when current bytes are unavailable (scoped=%s)', async (scoped) => {
    const { finding, ctx, tracer, span } = await fixture();
    ctx.accessPolicy = { ...ctx.accessPolicy!, scoped };
    const previous = await falsifyFinding(finding, ctx, tracer, span);
    ctx.fileContentMap.clear();
    const current = await falsifyFinding(previous, ctx, tracer, span);
    expect(current.provenance).toBeUndefined();
    expect(current.falsification?.status).toBe('needs-context');
    const newest = current.proofAttempts!.at(-1)!;
    if (newest.result.disposition === 'triage-only') throw new Error('Expected synthetic bound diagnostic');
    expect(newest.result.binding?.sourceHash).not.toBe(previous.provenance!.contentHash);
    expect(previous.provenance).toBeDefined();
  });

  it('preserves existing provenance for legacy callers without a scope policy', async () => {
    const { finding, ctx, tracer, span } = await fixture();
    const previous = await falsifyFinding(finding, ctx, tracer, span);
    delete ctx.accessPolicy;
    const current = await falsifyFinding(previous, ctx, tracer, span);
    expect(current.provenance).toEqual(previous.provenance);
  });

  it('refreshes source provenance without rebinding older evidence to changed bytes', async () => {
    const { finding, source, ctx, tracer, span } = await fixture();
    ctx.excludedAttackClasses = [{ label: 'synthetic', pattern: /synthetic bounded/iu, evidence: 'Synthetic explicit scope exclusion.' }];
    const previous = await falsifyFinding(finding, ctx, tracer, span);
    ctx.fileContentMap.set(finding.file, `${source}\n// current synthetic source revision`);
    const current = await falsifyFinding(previous, ctx, tracer, span);
    expect(current.provenance?.contentHash).not.toBe(previous.provenance?.contentHash);
    const records = current.proofAttempts!;
    expect(records).toHaveLength(2);
    if (records[0]!.result.disposition === 'triage-only' || records[1]!.result.disposition === 'triage-only') {
      throw new Error('Expected synthetic bound evidence');
    }
    expect(isBindingFresh(records[0]!.result.binding!, current)).toBe(false);
    expect(isBindingFresh(records[1]!.result.binding!, current)).toBe(true);
    expect(reduceFindingEvidence(current, records)).toEqual(current.derived);
  });

  it('binds a direct finding before the sealed-snippet admission check', async () => {
    const { finding, ctx, tracer, span } = await fixture();
    finding.codeSnippet = 'function missing() external {}';
    const out = await falsifyFinding(finding, ctx, tracer, span);
    expect(out.falsification?.status).toBe('gate-rejected');
    expect(out.falsification?.attempts[0]?.evidence).toContain('code snippet does not match');
    expect(agentCallAuto).not.toHaveBeenCalled();
    expect(finding.provenance).toBeUndefined();
  });

  it('retains heuristic warnings but still calls the validator with normalized source snippets', async () => {
    const { finding, ctx, tracer, span } = await fixture();
    ctx.fileContentMap.set(finding.file, 'contract Synthetic {\n function selected() external onlyOwner {}\n}');
    finding.codeSnippet = 'function selected ( ) external onlyOwner { }';
    finding.description = 'The selected function has no access control and could potentially accept an unauthorized caller.';
    const out = await falsifyFinding(finding, ctx, tracer, span);
    expect(agentCallAuto).toHaveBeenCalledOnce();
    expect(out.falsification?.status).toBe('needs-context');
    expect(out.falsification?.coverageWarnings).toEqual(expect.arrayContaining([
      expect.stringContaining('placeholder or hedging'), expect.stringContaining('Source-read heuristic'),
    ]));
    expect(out.falsification?.attempts).toContainEqual(expect.objectContaining({
      description: 'Advisory evidence-gate observations', result: 'path-hint',
    }));
    expect(out.derived?.technical).toBe('candidate');
  });

  it.each(['gate', 'provider'] as const)('creates source-fresh evidence before %s reduction and remains idempotent', async (path) => {
    const { finding, source, ctx, tracer, span } = await fixture();
    if (path === 'gate') ctx.excludedAttackClasses = [{ label: 'synthetic', pattern: /synthetic bounded/iu, evidence: 'Synthetic explicit scope exclusion.' }];
    else {
      finding.invariantTargetId = 'synthetic-target';
      const binding = { targetIds: ['synthetic-target'], targetFiles: [finding.file], claimIds: [], findingIds: [finding.id],
        expectedTests: [], assertionIds: [], polarity: 'diagnostic-only' as const };
      ctx.invariantProbeResults = [{
        tool: 'forge', command: ['forge', 'test'], status: 'passed', failureKind: 'none', durationMs: 0,
        stdout: '', stderr: '', name: 'synthetic-probe', reason: 'Synthetic diagnostic only', targetIds: ['synthetic-target'],
        plan: { id: 'synthetic-probe', kind: 'profile-provided', runner: 'foundry', command: ['forge', 'test'],
          targetIds: ['synthetic-target'], confidence: 1, reason: 'Synthetic diagnostic only', source: 'profile',
          executable: true, artifactKind: 'executable-test', binding },
        verification: { proofCapable: false, identityVerified: false, observedTests: [], observedAssertions: [],
          verdict: 'diagnostic', reason: 'Synthetic diagnostic only' },
      } satisfies InvariantExecutionProbeResult];
    }
    const out = await falsifyFinding(finding, ctx, tracer, span);
    const sourceHash = createHash('sha256').update(source).digest('hex');
    if (path === 'provider') expect(agentCallAuto).toHaveBeenCalledOnce();
    else expect(out.falsification?.attempts[0]?.description).toContain('program-published out-of-scope');
    expect(out.provenance?.contentHash).toBe(sourceHash);
    expect(out.proofAttempts?.length).toBe(path === 'provider' ? 2 : 1);
    for (const attempt of out.proofAttempts!) {
      expect(attempt.result.disposition).not.toBe('triage-only');
      if (attempt.result.disposition === 'triage-only') continue;
      expect(attempt.result.binding?.sourceHash).toBe(sourceHash);
      expect(isBindingFresh(attempt.result.binding!, out)).toBe(true);
    }
    expect(reduceFindingEvidence(out, out.proofAttempts!)).toEqual(out.derived);
    expect(finding.provenance).toBeUndefined();
  });
});
