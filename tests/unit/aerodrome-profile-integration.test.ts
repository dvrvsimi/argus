import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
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
import {
  buildProtocolContextCatalog,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
  scopeProtocolContextCatalog,
  scopeProtocolContextCatalogToAvailableHunters,
} from '../../src/context/protocol-context-router.js';

const testDir = dirname(fileURLToPath(import.meta.url));
const acquisitionRoot = resolve(testDir, '../../test/vulnerable-repos/Aerodrome');
const targetRoot = join(acquisitionRoot, 'contracts');
const scopePath = resolve(testDir, '../../src/knowledge/scopes/aerodrome-v2.scope');
const PINNED_COMMIT = '1ba30815bba620f7e9faa34769ffd00c214c9b82';

function profileMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'pinned Aerodrome profile integration binding',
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

function productionSolidityFiles(directory: string): string[] {
  const files: string[] = [];
  const visit = (current: string): void => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const absolute = join(current, entry.name);
      if (entry.isDirectory()) {
        visit(absolute);
      } else if (entry.isFile() && entry.name.endsWith('.sol')) {
        files.push(relative(targetRoot, absolute).replaceAll('\\', '/'));
      }
    }
  };
  visit(directory);
  return files.sort();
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

    const profileChecks = checks(entry!);
    expect(profileChecks).toHaveLength(22);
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

  it('keeps the explicit scope equal to the acquired 62-file production source set', () => {
    const scoped = scopeFiles();
    const acquired = productionSolidityFiles(join(targetRoot, 'contracts'));

    expect(scoped).toHaveLength(62);
    expect(scoped).toEqual(acquired);
    for (const file of scoped) expect(statSync(join(targetRoot, file)).isFile()).toBe(true);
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
    expect(coverage.totalUnits).toBe(173);
    expect(coverage.neverRouted).toBe(0);
    expect(coverage.failedDeliveryOnly).toBe(0);
    expect(coverage.manualOnly).toBe(1);
    expect(coverage.delivered).toBe(
      coverage.totalUnits - coverage.deterministicConsumer - coverage.manualOnly,
    );
  });
});
