import { describe, expect, it } from 'vitest';

import type { ProtocolEntry, ProtocolMatch, ProtocolProgramContext } from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema, UNKNOWN_PROGRAM_ELIGIBILITY_GUIDANCE } from '../../src/context/protocol-schema.js';
import { buildProtocolContextCatalog, projectProtocolContext } from '../../src/context/protocol-context-router.js';
import { buildProtocolClaimContextBlock, buildValidatorContextBlock, renderProgramContextBlock } from '../../src/context/hunter-preamble.js';

function syntheticProfile(asset: ProtocolProgramContext['asset']): ProtocolEntry {
  return {
    id: 'synthetic-policy', displayName: 'Synthetic policy', type: 'dex', trustModel: 'Local synthetic fixture.', notABug: [],
    fingerprint: {}, invariants: [], auditorHeuristics: [], historicalExploitClasses: [],
    programContext: {
      platform: 'Synthetic policy surface', programUrl: 'https://example.invalid/policy', acquiredAt: '2026-09-05',
      asset,
      attackerModel: ['Synthetic source review.'],
      validationBoundary: ['No execution authorized by this fixture.'],
      policySources: [{ kind: 'asset-scope', reference: 'synthetic.scope', priority: 1, appliesTo: 'Synthetic source scope only.' }],
      conflictRule: 'Missing policy is not an exclusion.', behaviorClaimPrecedence: 'pinned-source',
    },
  };
}

function syntheticMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry, genericEntry: null, confidence: 1, matchReason: 'synthetic fixture', relevantExploits: [],
    overflowChecksEnabled: null, readmeSnippet: '', runtimeSignals: [], runtimeHeuristics: [],
  };
}

describe('explicit unknown program eligibility', () => {
  it.each([
    { eligibleForSubmission: 'unknown', eligibleForBounty: 'unknown', maxSeverity: 'unknown' },
    { eligibleForSubmission: false, eligibleForBounty: false, maxSeverity: 'none' },
    { eligibleForSubmission: true, eligibleForBounty: true, maxSeverity: 'critical' },
    { eligibleForSubmission: true, eligibleForBounty: 'unknown', maxSeverity: 'unknown' },
  ] as const)('preserves policy facts without boolean coercion: %j', (facts) => {
    const profile = syntheticProfile({ identifier: 'synthetic@revision', assetType: 'source', ...facts });
    const parsed = ProtocolEntrySchema.parse(profile);
    expect(parsed.programContext!.asset).toEqual(profile.programContext!.asset);
    const rendered = renderProgramContextBlock(profile.programContext!);
    expect(rendered).toContain(`eligible_submission="${facts.eligibleForSubmission}"`);
    expect(rendered).toContain(`eligible_bounty="${facts.eligibleForBounty}"`);
    expect(rendered).toContain(`max_severity="${facts.maxSeverity}"`);
    const catalog = buildProtocolContextCatalog(syntheticMatch(profile));
    for (const request of [
      { phase: 'meta', hunter: 'chain-hunter' },
      { phase: 'validator' },
    ] as const) {
      const projection = projectProtocolContext(catalog, request);
      const text = projection.stableContent + projection.variableContent;
      expect(text).toContain(`eligible_for_submission="${facts.eligibleForSubmission}"`);
      expect(text).toContain(`eligible_for_bounty="${facts.eligibleForBounty}"`);
      expect(text).toContain(`max_severity="${facts.maxSeverity}"`);
    }
  });

  it.each([
    ['eligibleForSubmission', 'false'], ['eligibleForBounty', 'unverified'],
    ['eligibleForSubmission', null], ['maxSeverity', 'unlimited'], ['maxSeverity', null],
  ])('rejects undeclared policy labels: %s=%s', (field, value) => {
    const profile = syntheticProfile({ identifier: 'synthetic', assetType: 'source', eligibleForSubmission: 'unknown', eligibleForBounty: 'unknown', maxSeverity: 'unknown' });
    const malformed = { ...profile, programContext: { ...profile.programContext, asset: { ...profile.programContext!.asset, [field as string]: value } } };
    expect(ProtocolEntrySchema.safeParse(malformed).success).toBe(false);
  });

  it('retains unknown facts and their interpretation across legacy, validator and projected contexts', () => {
    const profile = syntheticProfile({ identifier: 'synthetic', assetType: 'source', eligibleForSubmission: 'unknown', eligibleForBounty: 'unknown', maxSeverity: 'unknown' });
    const match = syntheticMatch(profile);
    const catalog = buildProtocolContextCatalog(match);
    const programUnit = catalog.units.find(({ kind }) => kind === 'program-context')!;
    expect(programUnit.content).toContain('eligible_for_submission="unknown"');
    expect(programUnit.content).toContain('eligible_for_bounty="unknown"');
    expect(programUnit.content).toContain('max_severity="unknown"');
    const projection = projectProtocolContext(catalog, { phase: 'meta', hunter: 'chain-hunter', round: 1, batchFiles: ['Synthetic.sol'] });
    const validatorProjection = projectProtocolContext(catalog, { phase: 'validator' });
    for (const text of [
      programUnit.content,
      projection.stableContent + projection.variableContent,
      validatorProjection.stableContent + validatorProjection.variableContent,
      buildProtocolClaimContextBlock(match),
      buildValidatorContextBlock(match),
    ]) {
      expect(text).toContain(UNKNOWN_PROGRAM_ELIGIBILITY_GUIDANCE);
      expect(text).toContain('max_severity="unknown"');
      expect(text).not.toContain('max_severity="none"');
    }
  });
});
