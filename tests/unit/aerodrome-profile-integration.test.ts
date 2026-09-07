import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  loadProtocols,
  matchProtocol,
  type ProtocolEntry,
  type ProtocolMatch,
  type SpecificCheckEntry,
} from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema } from '../../src/context/protocol-schema.js';
import { resolveScopeDeclaration } from '../../src/context/scope-resolver.js';
import {
  buildProtocolContextCatalog,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
  scopeProtocolContextCatalog,
  scopeProtocolContextCatalogToAvailableHunters,
} from '../../src/context/protocol-context-router.js';

const testDir = dirname(fileURLToPath(import.meta.url));
const scopePath = resolve(testDir, '../../src/knowledge/scopes/aerodrome-v2.scope');
const profilePath = resolve(testDir, '../../src/knowledge/protocols/aerodrome.json');
const PINNED_COMMIT = '1ba30815bba620f7e9faa34769ffd00c214c9b82';

function profileMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'synthetic Aerodrome profile routing input; not target revision verification',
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

function scopeFiles(): string[] {
  return readFileSync(scopePath, 'utf8')
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'))
    .sort();
}

describe('Aerodrome V2 profile integration context', () => {
  it('fingerprint-matches the bounded basic-pool signal set', async () => {
    const match = await matchProtocol({
      protocolHints: ['dex', 'amm', 'vote-escrow'],
      dependencies: ['@openzeppelin/contracts', 'opengsn'],
      topLevelDirs: ['contracts'],
      structs: ['Aero', 'Pool', 'VotingEscrow', 'Voter', 'Gauge', 'Minter'],
      functions: ['createPool', 'swap', 'vote', 'depositManaged', 'updatePeriod'],
      testKeywords: [],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    });

    expect(match.entry.id).toBe('aerodrome');
    expect(match.confidence).toBe(1);
  });

  it('loads a schema-valid pinned profile with symmetric check assignments', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome');
    expect(entry).toBeDefined();
    expect(ProtocolEntrySchema.safeParse(entry).success).toBe(true);
    expect(entry!.programContext?.asset.identifier).toContain(PINNED_COMMIT);
    expect(entry!.programContext?.asset).toMatchObject({
      eligibleForSubmission: 'unknown',
      eligibleForBounty: 'unknown',
      maxSeverity: 'unknown',
    });
    expect(entry!.programContext?.acquiredAt).toBe('2026-09-04');

    const profileChecks = checks(entry!);
    expect(profileChecks).toHaveLength(24);
    const assigned = new Map<string, string[]>();
    for (const assignment of entry!.hunterAssignments ?? []) {
      const ids = Array.isArray(assignment.checkIds)
        ? assignment.checkIds
        : assignment.checkIds ? [assignment.checkIds] : [];
      for (const id of ids) assigned.set(id, [...(assigned.get(id) ?? []), assignment.hunter]);
    }
    for (const check of profileChecks) {
      expect(check.targetFiles?.length, `${check.id} has no source bundle`).toBeGreaterThan(0);
      expect([...check.hunters!].sort(), `${check.id} hunter assignment drift`)
        .toEqual([...(assigned.get(check.id!) ?? [])].sort());
    }
  });

  it('binds focused fee-custody, delayed-checkpoint, and zero-weight checks to source', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome')!;
    const byId = new Map(checks(entry).map((check) => [check.id, check]));

    expect(byId.get('aero-pool-fee-custody-accounting')?.targetFiles).toEqual([
      'contracts/Pool.sol',
      'contracts/PoolFees.sol',
      'contracts/factories/PoolFactory.sol',
      'contracts/Router.sol',
    ]);
    expect(byId.get('aero-rebase-week-cursors')?.check).toContain('20-iteration bound');
    expect(byId.get('aero-zero-weight-emission-disposition')?.targetFiles).toEqual([
      'contracts/Voter.sol',
      'contracts/Minter.sol',
      'contracts/Aero.sol',
    ]);

    const poolArea = entry.aggressiveSearchAreas?.find(({ surface }) => surface === 'amm.pool');
    expect(poolArea?.functions).toEqual(expect.arrayContaining(['_update0', '_update1', 'claimFees']));
    const rebaseArea = entry.aggressiveSearchAreas?.find(({ surface }) => surface === 'emissions.rebase');
    expect(rebaseArea?.functions).toEqual(expect.arrayContaining(['checkpointToken', '_claim']));
  });

  it('pins a canonical 62-path scope manifest without implying acquired-source equality', async () => {
    const scoped = scopeFiles();
    expect(scoped).toHaveLength(62);
    expect(new Set(scoped).size).toBe(scoped.length);
    for (const file of scoped) {
      expect(file).toMatch(/^contracts\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.sol$/u);
    }
    const raw = JSON.parse(readFileSync(profilePath, 'utf8')) as {
      scopeBoundary: {
        sourceMap: string;
        sourceRepository: string;
        sourceRevision: string;
        scopeFile: string;
        scopeFileSha256: string;
      };
    };
    const digest = createHash('sha256').update(readFileSync(scopePath)).digest('hex');
    expect(raw.scopeBoundary).toMatchObject({
      sourceMap: `https://github.com/aerodrome-finance/contracts/tree/${PINNED_COMMIT}/contracts`,
      sourceRepository: 'https://github.com/aerodrome-finance/contracts',
      sourceRevision: PINNED_COMMIT,
      scopeFile: 'src/knowledge/scopes/aerodrome-v2.scope',
      scopeFileSha256: digest,
    });
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome')!;
    const source = entry.programContext?.policySources.find(({ kind }) => kind === 'asset-scope');
    expect(source).toMatchObject({ reference: raw.scopeBoundary.scopeFile, sha256: digest });
    expect(source?.appliesTo).toContain(PINNED_COMMIT);
  });

  it('resolves the manifest only against newly created synthetic source files', async () => {
    // Disposable, test-owned source fixture; never reads an acquired checkout.
    const root = await mkdtemp(join(tmpdir(), 'argus-aerodrome-synthetic-scope-'));
    try {
      const scoped = scopeFiles();
      for (const file of [...scoped, 'contracts/UnscopedSynthetic.sol']) {
        expect(file).toMatch(/^contracts\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.sol$/u);
        const destination = join(root, file);
        await mkdir(dirname(destination), { recursive: true });
        await writeFile(destination, 'pragma solidity ^0.8.19; contract SyntheticFixture {}\n', 'utf8');
      }
      const declaration = {
        source: scopePath,
        kind: 'caller-file' as const,
        platform: 'unknown' as const,
        includes: scoped,
        excludes: [],
        authoritative: true,
      };
      const resolved = await resolveScopeDeclaration(root, declaration);
      expect(resolved.primaryFiles).toEqual(scoped);
      expect(resolved.evidenceFiles).toEqual([]);
      expect(resolved.diagnostics.every(({ status }) => status === 'matched')).toBe(true);
      expect(resolved.primaryFiles).not.toContain('contracts/UnscopedSynthetic.sol');

      const narrowed = await resolveScopeDeclaration(root, declaration, {
        callerExcludes: ['contracts/Pool.sol'],
      });
      expect(narrowed.primaryFiles).toEqual(scoped.filter((file) => file !== 'contracts/Pool.sol'));
      expect(narrowed.excludedFiles).toContain('contracts/Pool.sol');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('binds each intended-design source and verification ID without loading target evidence', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome')!;
    const scoped = new Set(scopeFiles());
    const checkIds = new Set(checks(entry).map(({ id }) => id));
    for (const claim of entry.intendedDesignClaims ?? []) {
      expect(claim.source.pinnedRevision).toBe(PINNED_COMMIT);
      for (const id of claim.verifyAgainst ?? []) expect(checkIds.has(id), claim.id).toBe(true);
      const sourceFiles = claim.source.kind === 'source-code'
        ? [claim.source.reference, ...(claim.source.additionalReferences ?? [])]
        : (claim.source.additionalReferences ?? []).filter((file) => file.startsWith('contracts/'));
      for (const file of sourceFiles) expect(scoped.has(file), `${claim.id}: ${file}`).toBe(true);
    }
  });

  it('keeps every profile source binding inside the explicit scope', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome')!;
    const fullCatalog = buildProtocolContextCatalog(profileMatch(entry));
    const scoped = scopeProtocolContextCatalog(fullCatalog, scopeFiles());

    expect(scoped.alignment.excludedFromProvider).toBe(0);
    expect(scoped.catalog.units.find(({ id }) => id === 'intended-design:aero-design-stable-rounding')?.files)
      .toEqual(expect.arrayContaining(['contracts/Pool.sol']));
    expect(scoped.catalog.units.filter(({ kind }) => kind === 'known-issue-claim'))
      .toHaveLength(7);
    expect(scoped.catalog.units.filter(({ kind }) => kind === 'known-issue-claim')
      .every(({ broadHistorical }) => broadHistorical)).toBe(true);
  });

  it('gives every provider-eligible unit terminal coverage in a clean projected run', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'aerodrome')!;
    const availableAssignments = (entry.hunterAssignments ?? []).filter(({ hunter }) =>
      hunter !== 'slot-graph'
    );
    const catalog = scopeProtocolContextCatalogToAvailableHunters(
      buildProtocolContextCatalog(profileMatch(entry)),
      availableAssignments.map(({ hunter }) => hunter),
    );
    const tracker = new ProtocolContextRoutingTracker(catalog);
    const allSurfaces = [...new Set([
      ...(entry.aggressiveSearchAreas ?? []).flatMap(({ surface }) => surface ? [surface] : []),
      ...(entry.criticalFlows ?? []).flatMap(({ surface }) => surface ? [surface] : []),
      ...checks(entry).flatMap((check) => [
        ...(check.surface ? [check.surface] : []),
        ...(check.surfaces ?? []),
      ]),
    ])];

    for (const [index, assignment] of availableAssignments.entries()) {
      const assignedUnits = catalog.units.filter((unit) =>
        unit.kind === 'specific-check' && unit.hunters.includes(assignment.hunter)
      );
      const projection = projectProtocolContext(catalog, {
        phase: assignment.hunter === 'chain-hunter' ? 'meta' : 'hunter',
        hunter: assignment.hunter,
        round: 1,
        batchFiles: assignedUnits.flatMap(({ files }) => files),
        checkIds: assignedUnits.flatMap(({ claimIds }) => claimIds),
        surfaces: allSurfaces,
      });
      const callName = `aerodrome_${assignment.hunter}_${index + 1}`;
      tracker.recordProjection(callName, projection.manifest);
      tracker.recordOutcome(callName, 'ok', 1);
    }

    const coverage = tracker.coverage();
    expect(coverage.totalUnits).toBe(178);
    expect(coverage.neverRouted).toBe(0);
    expect(coverage.failedDeliveryOnly).toBe(0);
    expect(coverage.manualOnly).toBe(1);
    expect(coverage.delivered).toBe(
      coverage.totalUnits - coverage.deterministicConsumer - coverage.manualOnly,
    );
  });
});
