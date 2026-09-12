import { describe, expect, it } from 'vitest';
import type { FindingV2 } from '../../src/types/index.js';
import { buildFalsifierEvidenceBundle } from '../../src/verify/falsifier-context.js';
import { buildFalsificationPrompt, type FalsificationContext } from '../../src/verify/falsifier.js';

function finding(): FindingV2 {
  return { id: 'synthetic-candidate', type: 'integer-underflow', severity: 'medium', confidence: 0,
    chain: 'evm', file: 'src/Synthetic.sol', lines: [200, 205], function: 'check',
    codeSnippet: 'SYNTHETIC_SNIPPET_ONCE', description: 'Synthetic candidate description',
    brokenAssumption: 'SYNTHETIC_ASSUMPTION_ONCE', prerequisites: ['SYNTHETIC_PREREQUISITE_ONCE'],
    exploitScenario: ['SYNTHETIC_SCENARIO_ONCE'], recommendation: '', references: [],
    validated: false, excluded: false, trace_id: '', audit_id: 'synthetic-audit', perspective: 'unit',
    invariantTargetId: 'selected-target' };
}

function context(): FalsificationContext {
  return { fileContentMap: new Map([['src/Synthetic.sol', Array.from({ length: 800 }, (_, i) =>
    `uint synthetic_${i + 1};`).join('\n')]]),
    materializedProbeSet: { dir: '/synthetic', manifestPath: '/synthetic/manifest', artifacts: [{
      planId: 'selected-plan', targetIds: ['selected-target'], kind: 'recipe', runner: 'unknown',
      executable: false, artifactKind: 'non-executable-blueprint', reason: 'selected setup', files: [],
    }] },
    ledgerModel: { assets: [{ file: 'src/Synthetic.sol', line: 200, kind: 'asset', symbol: 'selected', evidence: 'selected evidence' }],
      liabilities: [], settlements: [], externalTransfers: [], warnings: [] },
  };
}

describe('finding-scoped falsifier context', () => {
  it('does not change bundle hash or prompt bytes when unrelated corpus/probes/ledger grow', () => {
    const ctx = context();
    const before = buildFalsifierEvidenceBundle(finding(), ctx);
    const prompt = buildFalsificationPrompt(finding(), ctx);
    for (let i = 0; i < 200; i++) {
      const file = `src/Unrelated${i}.sol`;
      ctx.fileContentMap.set(file, 'UNRELATED_SOURCE'.repeat(500));
      ctx.materializedProbeSet!.artifacts.push({ planId: `unrelated-${i}`, targetIds: [`other-${i}`],
        kind: 'recipe', runner: 'unknown', executable: false, artifactKind: 'non-executable-blueprint',
        reason: 'UNRELATED_PROBE', files: [] });
      ctx.ledgerModel!.assets.push({ file, line: 1, kind: 'asset', symbol: 'unrelated', evidence: 'UNRELATED_LEDGER' });
      ctx.ledgerModel!.warnings.push('UNRELATED_WARNING');
    }
    expect(buildFalsifierEvidenceBundle(finding(), ctx).diagnostics).toEqual(before.diagnostics);
    expect(buildFalsificationPrompt(finding(), ctx)).toBe(prompt);
    expect(prompt).not.toContain('UNRELATED');
    expect(prompt).toContain('selected-plan');
  });

  it('keeps line-numbered bounded cited context and explicit broker expansion', () => {
    const ctx = context();
    const bundle = buildFalsifierEvidenceBundle(finding(), ctx);
    expect(bundle.sources[0]).toMatchObject({ startLine: 188, endLine: 307, partial: true });
    expect(bundle.sources[0].sourceHash).toMatch(/^[a-f0-9]{64}$/);
    expect(bundle.sources[0].content).toContain('200: uint synthetic_200;');
    expect(bundle.sources[0].content).not.toContain('uint synthetic_800;');
    expect(bundle.diagnostics.sourceBytes).toBeLessThanOrEqual(24000);
    const prompt = buildFalsificationPrompt(finding(), ctx);
    expect(prompt).toContain('registered broker Read/Grep/Glob');
    expect(prompt).toContain('needs-context');
    ctx.fileContentMap.set(finding().file, ctx.fileContentMap.get(finding().file)! + '\nuint change;');
    expect(buildFalsifierEvidenceBundle(finding(), ctx).diagnostics.sha256).not.toBe(bundle.diagnostics.sha256);
  });

  it('does not duplicate candidate premise fields and labels heuristic warnings advisory', () => {
    const prompt = buildFalsificationPrompt(finding(), context(), undefined, undefined, ['synthetic guard warning']);
    for (const field of ['SNIPPET', 'ASSUMPTION', 'PREREQUISITE', 'SCENARIO']) {
      expect(prompt.split(`SYNTHETIC_${field}_ONCE`)).toHaveLength(2);
    }
    expect(prompt).toContain('These heuristic warnings are not disproof');
  });

  it('does not guess an ambiguous basename or select arbitrary invariant targets for an empty assumption', () => {
    const ctx = context();
    ctx.fileContentMap.set('first/Other.sol', 'FIRST_UNRELATED');
    ctx.fileContentMap.set('second/Other.sol', 'SECOND_UNRELATED');
    const candidate = { ...finding(), description: 'Check Other.sol', brokenAssumption: '', invariantTargetId: undefined };
    const bundle = buildFalsifierEvidenceBundle(candidate, ctx);
    expect(bundle.sources).toHaveLength(1);
    expect(bundle.artifacts).toHaveLength(0);
    expect(bundle.unresolvedReferences).toEqual(['Other.sol']);
  });

  it('excludes shared-target artifacts explicitly bound to another finding', () => {
    const ctx = context();
    ctx.invariantProbePlans = [{ id: 'selected-plan', kind: 'static-only', runner: 'unknown',
      targetIds: ['selected-target'], confidence: 1, reason: 'synthetic', source: 'generic-recipe',
      executable: false, command: [], artifactKind: 'non-executable-blueprint', binding: {
        targetIds: ['selected-target'], targetFiles: ['src/Synthetic.sol'], claimIds: [],
        findingIds: ['different-finding'], expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
      } }];
    expect(buildFalsifierEvidenceBundle(finding(), ctx).artifacts).toHaveLength(0);
  });

  it('caps finding-related probe artifacts in the initial prompt bundle', () => {
    const ctx = context();
    for (let index = 0; index < 10; index++) {
      ctx.materializedProbeSet!.artifacts.push({
        planId: `selected-${index}`, targetIds: ['selected-target'], kind: 'recipe', runner: 'unknown',
        executable: false, artifactKind: 'non-executable-blueprint', reason: 'synthetic setup', files: [],
      });
    }
    const bundle = buildFalsifierEvidenceBundle(finding(), ctx);
    expect(bundle.artifacts).toHaveLength(4);
    expect(bundle.diagnostics.omittedArtifacts).toBe(7);
  });

  it('anchors an explicitly cited related source premise and binds the finding identity', () => {
    const ctx = context();
    ctx.fileContentMap.set('src/Related.sol', Array.from({ length: 700 }, (_, i) => `uint related_${i + 1};`).join('\n'));
    const candidate = { ...finding(), description: 'Inspect src/Related.sol:400 for the source premise' };
    const bundle = buildFalsifierEvidenceBundle(candidate, ctx);
    expect(bundle.sources[1].content).toContain('400: uint related_400;');
    expect(buildFalsifierEvidenceBundle({ ...candidate, id: 'another-candidate' }, ctx).diagnostics.sha256)
      .not.toBe(bundle.diagnostics.sha256);
  });

  it('bounds oversized lines without silently presenting a clipped line as complete', () => {
    const ctx = context();
    ctx.fileContentMap.set(finding().file, 'x'.repeat(100_000));
    const bundle = buildFalsifierEvidenceBundle({ ...finding(), lines: [1, 1] }, ctx);
    expect(bundle.sources[0]).toMatchObject({ partial: true, content: '' });
    expect(bundle.diagnostics.sourceBytes).toBe(0);
  });

  it('projects oversized contributor references instead of embedding raw records', () => {
    const marker = 'OVERSIZED_REFERENCE_TAIL';
    const candidate = { ...finding(), references: Array.from({ length: 20 }, (_, index) =>
      `reference-${index}-${'x'.repeat(700)}${marker}`) };
    const bundle = buildFalsifierEvidenceBundle(candidate, context());
    const prompt = buildFalsificationPrompt(candidate, context(), undefined, bundle);
    expect(bundle.references).toHaveLength(12);
    expect(bundle.omittedReferenceRecords).toBe(8);
    expect(bundle.references.every(reference => reference.truncated)).toBe(true);
    expect(prompt).not.toContain(marker);
    expect(prompt).toContain('omittedReferenceRecords');
  });
});
