import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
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
  projectProtocolContext,
  scopeProtocolContextCatalog,
} from '../../src/context/protocol-context-router.js';
import { resolveScopeDeclaration } from '../../src/context/scope-resolver.js';

const PROGRAM_URL = 'https://immunefi.com/bug-bounty/originprotocol/information/';
const PROFILE_FILE = 'src/knowledge/protocols/origin-protocol.json';
const SCOPE_FILE = 'src/knowledge/scopes/origin-protocol.scope';
const REVISIONS = new Set([
  '8b0cf08ab90dca90aef9fc1d302ac1c11496890d',
  '098b387f2c53be8f6864e0d0bddfd72832e5ab8d',
  'eff0d3d8221b5e1bbb3b6aacb5a1cfdd8626102a',
]);
const BUILD_CONTEXT_PATHS = [
  'origin-dollar/contracts/foundry.toml',
  'origin-dollar/contracts/package.json',
  'arm-oeth/foundry.toml',
  'arm-oeth/hardhat.config.js',
  'arm-oeth/package.json',
  'ousd-governance/foundry.toml',
  'ousd-governance/hardhat.config.js',
  'ousd-governance/package.json',
] as const;
const PROFILE_DOCUMENT_PATHS = [
  'origin-dollar/contracts/contracts/token/README-token-logic.md',
] as const;
const SUPPORTING_CONTEXT_PATHS = [...BUILD_CONTEXT_PATHS, ...PROFILE_DOCUMENT_PATHS] as const;

function profileMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'synthetic source-bound Origin routing input',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
    runtimeSignals: [],
    runtimeHeuristics: [],
  };
}

function checks(entry: ProtocolEntry): SpecificCheckEntry[] {
  return (entry.specificChecks ?? []).filter((check): check is SpecificCheckEntry =>
    typeof check !== 'string' && Boolean(check.id),
  );
}

async function originProfile(): Promise<ProtocolEntry> {
  // Other protocol tests deliberately mutate loader-returned entries to
  // exercise routing. Bind these source-profile assertions to a fresh parse
  // so serialized suites cannot leak that mutable test state into Origin.
  return ProtocolEntrySchema.parse(
    JSON.parse(readFileSync(PROFILE_FILE, 'utf8')),
  ) as ProtocolEntry;
}

function syntheticContext(symbols: string[]) {
  return {
    protocolHints: [], dependencies: ['@openzeppelin/contracts'], topLevelDirs: ['contracts'],
    structs: symbols, functions: symbols, testKeywords: [],
    buildFlags: { overflowChecks: null }, readmeSnippet: '',
    callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] }, detectedSemantics: [],
  };
}

function scopedManifestPath(file: string): string {
  if (file.startsWith('contracts/contracts/')) return `origin-dollar/${file}`;
  if (file.startsWith('src/contracts/')) return `arm-oeth/${file}`;
  if (file.startsWith('contracts/')) return `ousd-governance/${file}`;
  throw new Error(`Profile path is not relative to an active checkout: ${file}`);
}

describe('Origin Protocol profile integration context', () => {
  it('matches the Immunefi program through the explicit typed slug', async () => {
    const match = await matchProtocol(syntheticContext([]), { immunefi: PROGRAM_URL });
    expect(match.entry.id).toBe('origin-protocol');
    expect(match.confidence).toBe(1);
    expect(match.entry.immunefiSlug).toBe('originprotocol');
  });

  it('contains the real policy input and omits inert metadata blocks', async () => {
    const entry = await originProfile();
    expect(ProtocolEntrySchema.safeParse(entry).success).toBe(true);
    expect(entry.programContext).toMatchObject({
      platform: 'Immunefi', programUrl: PROGRAM_URL,
      asset: { eligibleForSubmission: 'unknown', eligibleForBounty: 'unknown', maxSeverity: 'critical' },
    });
    const raw = entry as unknown as Record<string, unknown>;
    expect(raw._provenance).toBeUndefined();
    expect(raw.scopeBoundary).toBeUndefined();
    expect(raw.bountyMeta).toBeUndefined();
  });

  it('fingerprint-matches each acquired repository family independently', async () => {
    const cases = [
      ['OUSD','VaultCore','WOETH','BaseCurveAMOStrategy','CrossChainMasterStrategy'],
      ['AbstractARM','MultiAssetARM','CapManager','OriginAssetAdapter','Abstract4626MarketWrapper'],
      ['Governance','ExponentialStaking','GovernorCompatibilityBravo','RewardsSource','Timelock'],
    ];
    for (const symbols of cases) {
      const match = await matchProtocol(syntheticContext(symbols));
      expect(match.entry.id, symbols.join(',')).toBe('origin-protocol');
      expect(match.confidence).toBeGreaterThan(0.7);
    }
  });

  it('has source-bound operational depth without repeated boilerplate', async () => {
    const entry = await originProfile();
    expect(entry.entryPoints?.length).toBeGreaterThanOrEqual(60);
    expect(entry.aggressiveSearchAreas?.length).toBeGreaterThanOrEqual(40);
    expect(entry.criticalFlows?.length).toBeGreaterThanOrEqual(15);
    expect(checks(entry)).toHaveLength(38);
    expect(entry.intendedDesignClaims).toHaveLength(23);
    expect(entry.researchReferences).toHaveLength(37);
    for (const area of entry.aggressiveSearchAreas ?? []) {
      expect(area.file).not.toMatch(/^(origin-dollar|arm-oeth|ousd-governance)\//u);
      expect(area.functions.length).toBeGreaterThan(0);
      expect(area.vulnerabilities.length).toBeGreaterThanOrEqual(3);
      expect(area.evidenceClass).toBe('implementation');
    }
    for (const item of checks(entry)) {
      expect(item.targetFiles?.length, item.id).toBeGreaterThan(0);
      expect(item.requiredEvidence?.length, item.id).toBeGreaterThanOrEqual(3);
      expect(item.falsifiers?.length, item.id).toBeGreaterThanOrEqual(3);
      expect(item.check).not.toContain('Establish the implementation behavior');
    }
    for (const item of entry.criticalFlows ?? []) expect(item.targetFiles?.length, item.name).toBeGreaterThan(0);
  });

  it('carries the official audit corpus as narrow, source-bound regression evidence', async () => {
    const entry = await originProfile();
    expect(entry.priorAuditCorpus?.status).toBe('available');
    expect(entry.priorAuditCorpus?.sourcesChecked).toHaveLength(38);
    expect(entry.knownIssueClaims).toHaveLength(47);
    expect(entry.fixRegressionChecks).toHaveLength(31);
    expect((entry.priorAuditCorpus as unknown as Record<string, unknown>).archiveRevision)
      .toBe('10cdfb66a49464087f10791471c7d9c51886a113');
    expect(entry.knownIssueClaims?.map(({id}) => id)).toEqual(expect.arrayContaining([
      'origin-audit-otoken-bounded-credit-relation',
      'origin-audit-queue-insolvency-balance',
      'origin-audit-cctp-fee-net-receipt',
      'origin-audit-staking-postponed-deposit-liveness',
      'origin-audit-stableswap-gauge-trust',
      'origin-audit-sonic-restake-liveness',
      'origin-audit-arm-pending-loss-recognition',
      'origin-audit-sonic-harvester-command-residual',
      'origin-audit-arm-cross-price-donation-liveness',
      'origin-audit-xogn-extension-rewards',
    ]));
    for (const item of entry.knownIssueClaims ?? []) {
      expect(item.source.kind, item.id).toBe('audit-report');
      expect(item.source.reference, item.id).toMatch(/^https:\/\/github\.com\/OriginProtocol\/security\/blob\//u);
      expect(item.source.additionalReferences?.[0], item.id)
        .toMatch(/^profile-research\/audit-corpus\/extracted\//u);
      expect((item.source as unknown as Record<string, unknown>).pdfSha256, item.id).toMatch(/^[a-f0-9]{64}$/u);
      expect((item.source as unknown as Record<string, unknown>).extractedTextSha256, item.id).toMatch(/^[a-f0-9]{64}$/u);
      expect(item.affectedSurfaces.length, item.id).toBeGreaterThan(0);
      expect(item.regressionChecks?.length, item.id).toBeGreaterThanOrEqual(2);
      expect(item.auditTreatment, item.id).not.toMatch(/automatically suppress|blanket suppression/u);
    }
    for (const item of entry.fixRegressionChecks ?? []) {
      expect(item.targets?.length, item.issue).toBeGreaterThan(0);
      expect(item.probeIdeas?.length, item.issue).toBeGreaterThanOrEqual(2);
      expect(item.falsifiesIf?.length, item.issue).toBeGreaterThanOrEqual(2);
    }
  });

  it('records documentation claims and material source/documentation drift explicitly', async () => {
    const entry = await originProfile();
    expect(entry.intendedDesignClaims?.filter(({source}) => source.kind === 'project-documentation').length)
      .toBe(20);
    expect(entry.intendedDesignClaims?.find(({id}) => id === 'origin-design-arm-upside-doc-drift')?.status)
      .toBe('superseded');
    expect(entry.intendedDesignClaims?.find(({id}) => id === 'origin-design-late-quorum-doc-drift')?.status)
      .toBe('unknown');
    expect(entry.intendedDesignClaims?.find(({id}) => id === 'origin-design-timelock-role-doc-state')?.status)
      .toBe('unknown');
    expect(checks(entry).map(({id}) => id)).toEqual(expect.arrayContaining([
      'origin-ccip-bridge-helpers',
      'origin-vault-admin-authority',
      'origin-stableswap-amo',
      'origin-sonic-staking',
      'origin-sonic-harvester',
    ]));
  });

  it('binds every source path to the manifest while retaining checkout-relative routing paths', async () => {
    const entry = await originProfile();
    const manifest = new Set(readFileSync(SCOPE_FILE, 'utf8').split(/\r?\n/u)
      .map((line) => line.trim()).filter((line) => line && !line.startsWith('#')));
    const profileFiles = new Set<string>();
    for (const area of entry.aggressiveSearchAreas ?? []) profileFiles.add(area.file);
    for (const item of entry.criticalFlows ?? []) for (const file of item.targetFiles ?? []) profileFiles.add(file);
    for (const item of checks(entry)) for (const file of item.targetFiles ?? []) profileFiles.add(file);
    const addLocalProfileFile = (file: string | undefined) => {
      if (file && /^(?:contracts\/contracts\/|src\/contracts\/|contracts\/)/u.test(file)) profileFiles.add(file);
    };
    for (const item of entry.intendedDesignClaims ?? []) {
      addLocalProfileFile(item.source.reference);
      for (const file of item.source.additionalReferences ?? []) addLocalProfileFile(file);
    }
    for (const item of entry.researchReferences ?? []) addLocalProfileFile(item.source);
    expect(profileFiles.size).toBeGreaterThanOrEqual(80);
    for (const file of profileFiles) expect(manifest.has(scopedManifestPath(file)), file).toBe(true);
  });

  it('keeps build descriptors and referenced design documents as evidence rather than primary source', async () => {
    const parsed = parseScopeTxt(readFileSync(SCOPE_FILE, 'utf8'));
    const sourcePaths = parsed.inScope.filter((file) => file.endsWith('.sol')).sort();
    const nonSourcePaths = parsed.inScope.filter((file) => !file.endsWith('.sol')).sort();
    expect(nonSourcePaths).toEqual([...SUPPORTING_CONTEXT_PATHS].sort());

    const fixtureRoot = await mkdtemp(join(tmpdir(), 'argus-origin-scope-'));
    try {
      for (const file of parsed.inScope) {
        const absolutePath = join(fixtureRoot, file);
        await mkdir(dirname(absolutePath), { recursive: true });
        await writeFile(absolutePath, 'synthetic scope fixture\n', 'utf8');
      }

      const resolved = await resolveScopeDeclaration(fixtureRoot, {
        source: SCOPE_FILE,
        kind: 'caller-file',
        platform: 'unknown',
        includes: parsed.inScope,
        excludes: parsed.outOfScope,
        authoritative: true,
      });

      expect(resolved.primaryFiles).toEqual(sourcePaths);
      expect(resolved.evidenceFiles).toEqual([...SUPPORTING_CONTEXT_PATHS].sort());
      for (const file of SUPPORTING_CONTEXT_PATHS) {
        expect(resolved.primaryFiles).not.toContain(file);
        expect(resolved.diagnostics.find(({ pattern }) => pattern === file)?.status).toBe('non-primary');
      }
    } finally {
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('canonicalizes every file-bound provider unit into the combined checkout scope', async () => {
    const entry = await originProfile();
    const allowed = readFileSync(SCOPE_FILE, 'utf8').split(/\r?\n/u)
      .map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
    const scoped = scopeProtocolContextCatalog(buildProtocolContextCatalog(profileMatch(entry)), allowed);
    const fileBoundProviderUnits = scoped.catalog.units.filter((unit) =>
      unit.consumer === 'provider' && unit.files.length > 0
    );

    expect(scoped.alignment.excludedFromProvider).toBe(0);
    expect(scoped.alignment.inScopeProviderUnits).toBe(scoped.alignment.fileBoundProviderUnits);
    expect(fileBoundProviderUnits.length).toBeGreaterThan(0);
    for (const unit of fileBoundProviderUnits) {
      for (const file of unit.files) expect(allowed, `${unit.id}:${file}`).toContain(file);
    }
  });

  it('admits every complete specific-check bundle with checkout-qualified batch paths', async () => {
    const entry = await originProfile();
    const allowed = readFileSync(SCOPE_FILE, 'utf8').split(/\r?\n/u)
      .map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
    const scoped = scopeProtocolContextCatalog(
      buildProtocolContextCatalog(profileMatch(entry)),
      allowed,
    ).catalog;

    for (const item of checks(entry)) {
      const batchFiles = item.targetFiles!.map(scopedManifestPath);
      const projection = projectProtocolContext(scoped, {
        phase: 'hunter',
        hunter: item.hunters![0],
        round: 1,
        batchFiles,
        completeBatchFiles: batchFiles,
        checkIds: [item.id!],
        surfaces: item.surface ? [item.surface] : [],
      });
      expect(projection.manifest.selected.map(({ unitId }) => unitId), item.id)
        .toContain(`specific-check:${item.id}`);
    }
  });

  it('uses targeted, symmetric hunter assignments instead of assigning every check everywhere', async () => {
    const entry = await originProfile();
    const profileChecks = checks(entry);
    const assigned = new Map<string, string[]>();
    for (const assignment of entry.hunterAssignments ?? []) {
      expect(assignment.checkIds).toBeInstanceOf(Array);
      for (const id of assignment.checkIds as string[]) {
        assigned.set(id, [...(assigned.get(id) ?? []), assignment.hunter]);
      }
    }
    for (const item of profileChecks) {
      expect([...(item.hunters ?? [])].sort(), item.id).toEqual([...(assigned.get(item.id!) ?? [])].sort());
      expect(item.hunters?.length, item.id).toBeGreaterThanOrEqual(2);
      expect(item.hunters?.length, item.id).toBeLessThan(10);
    }
    expect(checks(entry).find(({id}) => id === 'origin-cctp-auth')?.hunters)
      .toEqual(expect.arrayContaining(['access-control','chain-hunter','adversarial']));
    expect(checks(entry).find(({id}) => id === 'origin-cctp-auth')?.hunters)
      .not.toContain('token-behavior');
  });

  it('admits complete source bundles and rejects partial bundles', async () => {
    const entry = await originProfile();
    const catalog = buildProtocolContextCatalog(profileMatch(entry));
    const cases = [
      ['origin-vault-withdrawal-queue','accounting-invariants'],
      ['origin-arm-lp-queue','accounting-invariants'],
      ['origin-governance','access-control'],
    ] as const;
    for (const [id, hunter] of cases) {
      const item = checks(entry).find((check) => check.id === id)!;
      const allowed = item.targetFiles!;
      const scoped = scopeProtocolContextCatalog(catalog, allowed).catalog;
      const complete = projectProtocolContext(scoped, {
        phase: 'hunter', hunter, round: 1, batchFiles: allowed,
        completeBatchFiles: allowed, checkIds: [id], surfaces: [item.surface!],
      });
      expect(complete.manifest.selected.map(({unitId}) => unitId), id).toContain(`specific-check:${id}`);
      const partialFiles = allowed.slice(0, -1);
      const partial = projectProtocolContext(scoped, {
        phase: 'hunter', hunter, round: 1, batchFiles: partialFiles,
        completeBatchFiles: partialFiles, checkIds: [id], surfaces: [],
      });
      expect(partial.manifest.selected.map(({unitId}) => unitId), id).not.toContain(`specific-check:${id}`);
    }
  });

  it('routes program policy only to synthesis or validation', async () => {
    const entry = await originProfile();
    const catalog = buildProtocolContextCatalog(profileMatch(entry));
    const ordinary = projectProtocolContext(catalog, { phase: 'hunter', hunter: 'accounting-invariants', round: 1 });
    const validator = projectProtocolContext(catalog, { phase: 'validator', hunter: 'validator', round: 1 });
    expect(ordinary.manifest.selected.map(({unitId}) => unitId)).not.toContain('program-context');
    expect(validator.manifest.selected.map(({unitId}) => unitId)).toContain('program-context');
  });

  it('uses exact source revisions and concrete slot/function identifiers', async () => {
    const entry = await originProfile();
    for (const item of entry.intendedDesignClaims ?? []) {
      expect(['source-code','project-documentation']).toContain(item.source.kind);
      if (item.source.kind === 'source-code') {
        expect(REVISIONS.has(item.source.pinnedRevision ?? ''), item.id).toBe(true);
      } else {
        expect(item.source.reference, item.id).toMatch(/^https:\/\//u);
        expect(item.source.date ?? item.source.pinnedRevision, item.id).toBeTruthy();
        expect(item.source.additionalReferences?.length, item.id).toBeGreaterThan(0);
      }
      expect(item.verifyAgainst?.length, item.id).toBeGreaterThan(0);
    }
    const composite = entry.compositeAttackProfile!;
    for (const slot of composite.valueBearingSlots ?? []) expect(slot).toMatch(/^[A-Za-z0-9_]+::[A-Za-z0-9_]+$/u);
    for (const fn of composite.dispatcherFunctions ?? []) expect(fn).toMatch(/^[A-Za-z0-9_]+::[A-Za-z0-9_]+$/u);
    expect(JSON.stringify(composite)).not.toMatch(/conceptual|unresolved|exact symbols/u);
  });
});
