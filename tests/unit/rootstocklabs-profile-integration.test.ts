import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { parseScopeTxt } from '../../src/context/scope-detector.js';
import {
  matchProtocol,
  type ProtocolEntry,
  type ProtocolMatch,
  type SpecificCheckEntry,
} from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema } from '../../src/context/protocol-schema.js';
import {
  buildProtocolContextCatalog,
  scopeProtocolContextCatalog,
} from '../../src/context/protocol-context-router.js';

const PROGRAM_URL = 'https://immunefi.com/bug-bounty/rootstocklabs/information/';
const PROFILE_FILE = 'src/knowledge/protocols/rootstocklabs.json';
const SCOPE_FILE = 'src/knowledge/scopes/rootstocklabs.scope';
const REVISIONS = new Set([
  'bc01477a9eb108e45acf47b54ed6eb8db5a269b1',
  '8c4a514de6a36e81b5f4cf120ae3df78a01c9d51',
  'eaefb508ef0902a6e22c9ffb3cf5a841bc3f605f',
  'npm:@rsksmart/btc-transaction-solidity-helper@0.3.0',
]);
const ASSET_ADDRESSES = [
  '0x9270733402dc7c5730ea24268fc11039fd75e189',
  '0x9a0678742cfb567874eb4e99df2106bded78f5e4',
  '0xbe4d93b3afd9921cac66704ffd3caf662886fb73',
  '0x9a48c6b18aa000d0bd35d55616bcc98ad3553e7a',
  '0xb2c65bbf276cc5ccae73c0ab29b609a129080639',
  '0xaaff2c6d3185ccd03d9781e689005c314b936ac1',
  '0xd8d956312222d8acabb58569cc960a93b1aa2f7a',
  '0xb0824559df4a0872a61b228466bad12e733f7dec',
  '0x2acc95758f8b5f583470ba265eb685a8f45fc9d5',
] as const;

function syntheticContext(symbols: string[], dependencies: string[] = []) {
  return {
    protocolHints: [], dependencies, topLevelDirs: ['src', 'contracts'],
    structs: symbols, functions: symbols, testKeywords: [],
    buildFlags: { overflowChecks: null }, readmeSnippet: '',
    callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] }, detectedSemantics: [],
  };
}

function profileMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry, genericEntry: null, confidence: 1,
    matchReason: 'synthetic source-bound RootstockLabs routing input',
    relevantExploits: [], overflowChecksEnabled: null, readmeSnippet: '',
    runtimeSignals: [], runtimeHeuristics: [],
  };
}

function checks(entry: ProtocolEntry): SpecificCheckEntry[] {
  return (entry.specificChecks ?? []).filter((check): check is SpecificCheckEntry =>
    typeof check !== 'string' && Boolean(check.id));
}

function rootstockProfile(): ProtocolEntry {
  return ProtocolEntrySchema.parse(JSON.parse(readFileSync(PROFILE_FILE, 'utf8'))) as ProtocolEntry;
}

function scopedManifestPath(file: string): string {
  if (file === 'contracts/BtcUtils.sol' || file === 'contracts/OpCodes.sol') {
    return `btc-transaction-solidity-helper-0.3.0/package/${file}`;
  }
  if (/^contracts\/(?:RIF|util|ERC677\/)/u.test(file)) return `RIF-Token/${file}`;
  if (/^contracts\/(?:ERC677|IERC677|IERC677TransferReceiver)\.sol$/u.test(file)) return `erc677/${file}`;
  if (/^(?:src|script)\//u.test(file) || file === 'addresses.json') return `liquidity-bridge-contract/${file}`;
  throw new Error(`unmapped profile path: ${file}`);
}

describe('RootstockLabs smart-contract profile integration context', () => {
  it('matches the Immunefi program through the explicit typed slug', async () => {
    const match = await matchProtocol(syntheticContext([]), { immunefi: PROGRAM_URL });
    expect(match.entry.id).toBe('rootstocklabs');
    expect(match.confidence).toBe(1);
    expect(match.entry.immunefiSlug).toBe('rootstocklabs');
  });

  it('contains the typed policy boundary and all nine exact smart-contract assets', () => {
    const entry = rootstockProfile();
    expect(entry.programContext).toMatchObject({
      platform: 'Immunefi', programUrl: PROGRAM_URL,
      asset: { eligibleForSubmission: 'unknown', eligibleForBounty: 'unknown', maxSeverity: 'critical' },
    });
    const boundary = entry.programContext?.validationBoundary.join(' ').toLowerCase() ?? '';
    for (const address of ASSET_ADDRESSES) expect(boundary).toContain(address);
    expect(boundary).toContain('quotes');
    expect(boundary).toContain('unresolved');
    expect(boundary).toContain('all nine primary verified sources match');
    expect(boundary).toContain('critical—governance-result manipulation');
    expect(boundary).toContain('high—theft or permanent freezing');
    expect(boundary).toContain('medium—operation failure');
    expect(boundary).toContain('low—failure to deliver');
    const raw = entry as unknown as Record<string, unknown>;
    expect(raw._provenance).toBeUndefined();
    expect(raw.scopeBoundary).toBeUndefined();
    expect(raw.bountyMeta).toBeUndefined();
  });

  it('fingerprint-matches each acquired smart-contract family independently', async () => {
    const cases = [
      ['PegInContract','PegOutContract','CollateralManagementContract','FlyoverDiscovery','PauseRegistry'],
      ['BtcUtils','OpCodes','TxRawOutput','parseNullDataScript','validateP2SHAdress'],
      ['RIFToken','TokenManager','LockupAccount','AddressLinker','AddressHelper'],
      ['ERC677','IERC677','IERC677TransferReceiver','transferAndCall'],
    ];
    for (const symbols of cases) {
      const match = await matchProtocol(syntheticContext(symbols));
      expect(match.entry.id, symbols.join(',')).toBe('rootstocklabs');
      expect(match.confidence).toBeGreaterThan(0.4);
    }
  });

  it('has source-bound operational depth across Flyover and RIF Token', () => {
    const entry = rootstockProfile();
    expect(entry.invariants?.length).toBeGreaterThanOrEqual(18);
    expect(entry.entryPoints?.length).toBeGreaterThanOrEqual(60);
    expect(entry.aggressiveSearchAreas?.length).toBeGreaterThanOrEqual(16);
    expect(entry.criticalFlows?.length).toBeGreaterThanOrEqual(14);
    expect(checks(entry).length).toBeGreaterThanOrEqual(25);
    expect(entry.intendedDesignClaims?.length).toBeGreaterThanOrEqual(19);
    expect(entry.researchReferences?.length).toBeGreaterThanOrEqual(18);
    for (const area of entry.aggressiveSearchAreas ?? []) {
      expect(area.functions.length, area.file).toBeGreaterThan(0);
      expect(area.vulnerabilities.length, area.file).toBeGreaterThanOrEqual(3);
      expect(area.evidenceClass).toBe('implementation');
    }
    for (const check of checks(entry)) {
      expect(check.targetFiles?.length, check.id).toBeGreaterThan(0);
      expect(check.requiredEvidence?.length, check.id).toBeGreaterThanOrEqual(3);
      expect(check.falsifiers?.length, check.id).toBeGreaterThanOrEqual(2);
      expect(check.hunters?.length, check.id).toBeGreaterThan(0);
    }
  });

  it('maps all seven direct audit findings with exact provenance and narrow regressions', () => {
    const entry = rootstockProfile();
    expect(entry.priorAuditCorpus?.status).toBe('partial');
    expect(entry.knownIssueClaims).toHaveLength(7);
    expect(entry.fixRegressionChecks).toHaveLength(7);
    expect((entry.priorAuditCorpus as unknown as Record<string, unknown>).directFindingCount).toBe(7);
    expect(entry.priorAuditCorpus?.limitation).toContain('No direct public audit of the current Flyover source was found');
    expect(entry.knownIssueClaims?.map(({id}) => id)).toEqual([
      'rootstock-rif-001-transfer-restrictions',
      'rootstock-rif-002-shareholder-authorization',
      'rootstock-rif-003-manager-lockout',
      'rootstock-rif-004-redemption-reuse',
      'rootstock-rif-005-transferandcall-visibility',
      'rootstock-rif-006-redeem-return',
      'rootstock-rif-007-address-validation',
    ]);
    for (const claim of entry.knownIssueClaims ?? []) {
      expect(claim.status, claim.id).toBe('fixed');
      expect(claim.source.kind, claim.id).toBe('audit-report');
      expect((claim.source as unknown as Record<string, unknown>).pdfSha256, claim.id)
        .toBe('acef025c441dac163b2d849e6ba82f3673b177f39d2e3886ec95f1b9167d4797');
      expect((claim.source as unknown as Record<string, unknown>).extractedTextSha256, claim.id)
        .toBe('e8b5fe3f462140139866cfb1c730d0bfd730eb270fbd9fe01b20c99be7ed85ef');
      expect(claim.regressionChecks?.length, claim.id).toBeGreaterThanOrEqual(2);
      expect(claim.auditTreatment, claim.id).not.toMatch(/blanket|automatically suppress/iu);
    }
  });

  it('keeps source identities, audit applicability, and design authority explicit', () => {
    const entry = rootstockProfile();
    const revisions = new Set<string>();
    for (const claim of entry.intendedDesignClaims ?? []) {
      if (claim.source.pinnedRevision) revisions.add(claim.source.pinnedRevision);
      expect(claim.verifyAgainst?.length, claim.id).toBeGreaterThan(0);
      expect(claim.applicability, claim.id).toMatch(/pinned|source|deployment|npm|documentation/iu);
    }
    for (const reference of entry.researchReferences ?? []) {
      if (reference.pinnedRevision) revisions.add(reference.pinnedRevision);
      expect(reference.applicability, reference.title).toBeTruthy();
      expect(reference.offensiveUse, reference.title).toBeTruthy();
    }
    for (const revision of REVISIONS) expect(revisions).toContain(revision);
    const verifiedSource = entry.researchReferences?.find(({title}) => title === 'Blockscout verified-source binding');
    expect(verifiedSource?.pinnedRevision).toMatch(/^local-index-sha256:[0-9a-f]{64}$/u);
    expect(verifiedSource?.applicability).toContain('all nine assets');
    expect(entry.researchReferences?.find(({title}) => title === 'Modern ERC-677 compatibility implementation')?.applicability)
      .toContain('testing-only');
  });

  it('binds every file-bearing profile unit into the explicit multi-checkout scope', () => {
    const entry = rootstockProfile();
    const parsed = parseScopeTxt(readFileSync(SCOPE_FILE, 'utf8'));
    const manifest = new Set(parsed.inScope);
    expect(parsed.outOfScope).toContain('liquidity-bridge-contract/src/legacy/LiquidityBridgeContract.sol');
    const files = new Set<string>();
    for (const area of entry.aggressiveSearchAreas ?? []) files.add(area.file);
    for (const item of entry.criticalFlows ?? []) for (const file of item.targetFiles ?? []) files.add(file);
    for (const item of checks(entry)) for (const file of item.targetFiles ?? []) files.add(file);
    for (const claim of entry.intendedDesignClaims ?? []) {
      if (!claim.source.reference.includes('://')) files.add(claim.source.reference);
      for (const file of claim.source.additionalReferences ?? []) {
        if (!file.includes('://') && file.endsWith('.sol')) files.add(file);
      }
    }
    for (const reference of entry.researchReferences ?? []) {
      if (reference.source && !reference.source.includes('://') && /\.(?:sol|json)$/u.test(reference.source)) {
        files.add(reference.source);
      }
    }
    expect(files.size).toBeGreaterThanOrEqual(20);
    for (const file of files) expect(manifest.has(scopedManifestPath(file)), file).toBe(true);

    const scoped = scopeProtocolContextCatalog(buildProtocolContextCatalog(profileMatch(entry)), parsed.inScope);
    expect(scoped.alignment.excludedFromProvider).toBe(0);
    expect(scoped.alignment.inScopeProviderUnits).toBe(scoped.alignment.fileBoundProviderUnits);
  });
});
