import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  assertImmunefiPolicyMatchesUrl,
  fetchImmunefiProgramPolicy,
  parseImmunefiProgramUrl,
  parseOfficialImmunefiProgramPage,
} from '../../src/context/immunefi-program.js';
import {
  augmentMatchWithPublicSources,
  type ProtocolMatch,
} from '../../src/context/protocol-context.js';

const smartContractAsset = {
  id: 'asset-1',
  type: 'smart_contract',
  url: 'https://scan.example/address/0x0000000000000000000000000000000000000001',
  description: 'Vault.sol',
  isPrimacyOfImpact: false,
};

function flightHtml(overrides: Record<string, unknown> = {}): string {
  const outOfScope = 'Previously disclosed behavior is excluded.\nSecond line.';
  const prohibited = 'No production-system testing.';
  const stream = [
    `a:T${Buffer.byteLength(outOfScope).toString(16)},${outOfScope}`,
    `b:T${Buffer.byteLength(prohibited).toString(16)},${prohibited}`,
    `1:${JSON.stringify({ bounty: {
      slug: 'demo',
      assets: [smartContractAsset],
      programImpacts: [
        { id: 1, assetType: 'smart_contract', severity: 'critical', description: 'Loss of funds' },
        { id: 2, assetType: 'websites_and_applications', severity: 'high', description: 'Web impact' },
      ],
      programRewards: [
        { id: 3, assetType: 'smart_contract', severity: 'critical', minReward: 10, maxReward: 100 },
        { id: 4, assetType: 'websites_and_applications', severity: 'high', maxReward: 5 },
      ],
      knownIssues: [{ id: 5, description: 'Known issue', link: 'https://example.test/issue' }],
      customOutOfScopeInformation: '$a',
      defaultOutOfScopeSmartContract: '$a',
      prohibitedActivites: '$b',
      proofOfConceptType: 'required',
      primacy: 'primacy_of_impact',
      maxBounty: 100,
      ...overrides,
    } })}`,
  ].join('\n');
  return `<html><body><script>self.__next_f.push(${JSON.stringify([1, stream])})</script></body></html>`;
}

describe('official Immunefi program acquisition', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('accepts only canonical HTTPS Immunefi bounty URLs', () => {
    expect(parseImmunefiProgramUrl('https://immunefi.com/bug-bounty/Demo/information/')).toEqual({
      programId: 'demo',
      programUrl: 'https://immunefi.com/bug-bounty/demo/',
    });
    expect(() => parseImmunefiProgramUrl('http://immunefi.com/bug-bounty/demo/')).toThrow(/HTTPS/u);
    expect(() => parseImmunefiProgramUrl('https://evil.example/bug-bounty/demo/')).toThrow(/immunefi\.com/u);
    expect(() => parseImmunefiProgramUrl('https://immunefi.com/not-a-bounty/demo/')).toThrow(/Expected/u);
  });

  it('extracts smart-contract policy and resolves length-prefixed Flight text', () => {
    const policy = parseOfficialImmunefiProgramPage(flightHtml(), 'demo');
    expect(policy.assets).toHaveLength(1);
    expect(policy.impacts).toEqual([
      expect.objectContaining({ assetType: 'smart_contract', severity: 'critical', description: 'Loss of funds' }),
    ]);
    expect(policy.rewards).toEqual([
      expect.objectContaining({ assetType: 'smart_contract', minReward: 10, maxReward: 100 }),
    ]);
    expect(policy.exclusions.customOutOfScopeInformation).toContain('Second line.');
    expect(policy.exclusions.knownIssues).toEqual([
      expect.objectContaining({ id: 5, description: 'Known issue' }),
    ]);
    expect(policy.prohibitedActivities).toBe('No production-system testing.');
  });

  it('cross-checks the official API against the official scope page and binds both hashes', async () => {
    const assetsRaw = JSON.stringify([smartContractAsset]);
    const scopeHtml = flightHtml();
    const fetchMock = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith('/api/programs/demo/assets')) return new Response(assetsRaw);
      if (url.endsWith('/bug-bounty/demo/scope/')) return new Response(scopeHtml);
      throw new Error(`unexpected URL ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    const policy = await fetchImmunefiProgramPolicy('https://immunefi.com/bug-bounty/demo/information/');

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(policy.sources.assetsUrl).toBe('https://immunefi.com/api/programs/demo/assets');
    expect(policy.sources.assetsSha256).toBe(createHash('sha256').update(assetsRaw).digest('hex'));
    expect(policy.sources.scopeSha256).toBe(createHash('sha256').update(scopeHtml).digest('hex'));
    expect(policy.impacts).toHaveLength(1);
  });

  it('fails closed when the official asset surfaces disagree', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith('/api/programs/demo/assets')) {
        return new Response(JSON.stringify([{ ...smartContractAsset, description: 'Different.sol' }]));
      }
      return new Response(flightHtml());
    }));

    await expect(fetchImmunefiProgramPolicy('https://immunefi.com/bug-bounty/demo/'))
      .rejects.toThrow(/disagree/u);
  });

  it('fails closed when required smart-contract impacts are absent', () => {
    expect(() => parseOfficialImmunefiProgramPage(
      flightHtml({ programImpacts: [] }),
      'demo',
    )).toThrow(/no smart-contract impacts/u);
  });

  it('feeds the same pinned policy into protocol context without another fetch', async () => {
    const page = parseOfficialImmunefiProgramPage(flightHtml(), 'demo');
    const policy = {
      ...page,
      programUrl: 'https://immunefi.com/bug-bounty/demo/',
      acquiredAt: '2026-09-12T00:00:00.000Z',
      sources: {
        assetsUrl: 'https://immunefi.com/api/programs/demo/assets',
        assetsSha256: 'a'.repeat(64),
        scopeUrl: 'https://immunefi.com/bug-bounty/demo/scope/',
        scopeSha256: 'b'.repeat(64),
      },
    };
    const fetchMock = vi.fn(async () => { throw new Error('unexpected fetch'); });
    vi.stubGlobal('fetch', fetchMock);
    const match = {
      entry: { id: 'generic', notABug: [] },
      confidence: 0,
      matchReason: 'synthetic',
      relevantExploits: [],
      overflowChecksEnabled: null,
      readmeSnippet: '',
    } as unknown as ProtocolMatch;

    const augmented = await augmentMatchWithPublicSources(match, {
      immunefiUrl: policy.programUrl,
      immunefiPolicy: policy,
    });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(augmented.entry.programContext?.validationBoundary)
      .toEqual(expect.arrayContaining([
        expect.stringContaining('Official smart-contract impacts'),
        expect.stringContaining('Proof-of-concept policy'),
      ]));
    expect(augmented.entry.programContext?.policySources).toEqual(expect.arrayContaining([
      expect.objectContaining({ reference: policy.sources.scopeUrl, sha256: 'b'.repeat(64) }),
    ]));
    expect(augmented.entry.notABug).toEqual(expect.arrayContaining([
      expect.stringContaining('Known issue'),
    ]));
    expect(() => assertImmunefiPolicyMatchesUrl(
      policy,
      'https://immunefi.com/bug-bounty/other/',
    )).toThrow(/identity/u);
  });
});
