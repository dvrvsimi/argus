import { describe, expect, it } from 'vitest';

import {
  buildAuditReportV3,
  buildProofLedger,
  deriveAuditCoverage,
  parseAuditReportV3,
  type SourceMaterializationOmissionReason,
  type SourceMaterializationSummary,
} from '../../src/report/schema-v3.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import type { FindingV2 } from '../../src/types/index.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';
import { finalizeFalsificationOutcome } from '../../src/verify/evidence-ledger.js';

function finding(): FindingV2 {
  return {
    id: 'F-report', type: 'integer-underflow', severity: 'medium', confidence: 0.8,
    chain: 'evm', file: 'src/Vault.sol', lines: [1, 3], function: 'withdraw',
    codeSnippet: 'function withdraw() external {}', description: 'candidate',
    brokenAssumption: 'assets cover liabilities', exploitScenario: ['call withdraw'],
    prerequisites: [], recommendation: 'fix', references: [], validated: false,
    excluded: false, trace_id: 'trace', audit_id: 'audit', perspective: 'test',
  };
}

function probePlan(id: string): InvariantProbePlan {
  return {
    id, kind: 'existing-test', runner: 'foundry', command: ['forge', 'test'],
    targetIds: [], confidence: 1, reason: 'coverage fixture', source: 'existing-tests',
    executable: true, artifactKind: 'executable-test',
    binding: {
      targetIds: [], targetFiles: [], claimIds: [], findingIds: [],
      expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
    },
  };
}

function probeResult(plan: InvariantProbePlan): InvariantExecutionProbeResult {
  return {
    tool: 'forge', command: plan.command, status: 'passed', durationMs: 1,
    stdout: '', stderr: '', name: plan.id, reason: plan.reason,
    targetIds: [], plan,
    verification: {
      proofCapable: false, identityVerified: false, observedTests: [],
      observedAssertions: [], verdict: 'diagnostic', reason: 'fixture',
    },
  };
}

function repositoryProbe(): InvariantExecutionProbeResult {
  const plan = probePlan('synthetic-repository-probe');
  return probeResult(plan);
}

function sourceMaterialization(
  reason?: SourceMaterializationOmissionReason,
): SourceMaterializationSummary {
  return {
    schemaVersion: 1,
    explicitScope: true,
    selectedPrimaryFiles: 2,
    materializedPrimaryFiles: reason ? 1 : 2,
    materializedPrimaryBytes: 128,
    perFileByteLimit: 4 * 1024 * 1024,
    corpusByteLimit: 64 * 1024 * 1024,
    omittedPrimaryFiles: reason ? [{ path: 'src/Omitted.sol', reason }] : [],
  };
}

describe('audit report schema v3', () => {
  it.each(['gate-rejected', 'failed-validation'] as const)('reports %s as an eligibility gap, never disproof', status => {
    const pending = finalizeFalsificationOutcome(finding(), {
      finding_id: 'F-report', trace_id: 'trace', survived: false, status,
      proofLevel: 'none', attempts: [],
    });
    const coverage = deriveAuditCoverage({ findings: [pending] });
    expect(coverage).toMatchObject({ status: 'partial', findings: { gateRejected: 1, needsContext: 0 } });
    expect(coverage.gaps).toContainEqual(expect.objectContaining({ code: 'finding-gate-rejected', count: 1 }));
    expect(buildProofLedger([pending])[0]).toMatchObject({ technicalStatus: 'candidate', proofLevel: 'none' });
    const report = buildAuditReportV3({ auditId: 'synthetic-gate', target: 'synthetic',
      protocolContextMode: 'legacy-full',
      timestamp: '2026-09-08T00:00:00.000Z', findings: [pending], coverage, body: {},
      scopeResolution: { source: 'synthetic', platform: 'unknown', explicit: true,
        declaration_kind: 'caller-globs', in_scope: ['src/Vault.sol'], out_of_scope: [], evidence_files: [], diagnostics: [] },
    });
    expect(parseAuditReportV3(report).coverage.findings.gateRejected).toBe(1);
  });

  it('derives complete, partial, and degraded coverage from concrete gaps', () => {
    const zeroWork = deriveAuditCoverage({ findings: [] });
    expect(zeroWork.status).toBe('degraded');
    expect(zeroWork.gaps.find((gap) => gap.code === 'no-audit-work')?.blocking).toBe(true);

    const pending = finalizeFalsificationOutcome(finding(), {
      finding_id: 'F-report', trace_id: 'trace', survived: true,
      status: 'needs-context', proofLevel: 'static', attempts: [],
    });
    const partial = deriveAuditCoverage({ findings: [pending] });
    expect(partial.status).toBe('partial');
    expect(partial.gaps.map((gap) => gap.code)).toContain('finding-context-unresolved');

    const unassessed = finalizeFalsificationOutcome(finding(), {
      finding_id: 'F-report', trace_id: 'trace', survived: false,
      status: 'unassessed', unassessedReason: 'provider-error', attempts: [],
    });
    const degraded = deriveAuditCoverage({ findings: [unassessed] });
    expect(degraded.status).toBe('degraded');
    expect(degraded.gaps.find((gap) => gap.code === 'finding-unassessed')?.blocking).toBe(true);
  });

  it('adds a stable envelope and normalized proof ledger to the detailed body', () => {
    const pending = finalizeFalsificationOutcome(finding(), {
      finding_id: 'F-report', trace_id: 'trace', survived: true,
      status: 'needs-poc', proofLevel: 'static', attempts: [],
    });
    const coverage = deriveAuditCoverage({ findings: [pending] });
    const report = buildAuditReportV3({
      auditId: 'audit', target: '/tmp/target', timestamp: '2026-08-17T00:00:00.000Z',
      protocolContextMode: 'legacy-full',
      scopeResolution: {
        source: 'synthetic', platform: 'unknown', explicit: true,
        declaration_kind: 'caller-globs', in_scope: ['src/Vault.sol'],
        out_of_scope: [], evidence_files: [], diagnostics: [],
      }, coverage, findings: [pending],
      body: { summary: { findings: 1 }, findings: ['legacy-value'] },
    });
    expect(report.schemaVersion).toBe('3.0');
    expect(report.protocolContextMode).toBe('legacy-full');
    expect(report.coverageStatus).toBe('partial');
    expect(report.scopeResolution?.explicit).toBe(true);
    expect(report.proofCeiling).toMatchObject({
      level: 'none', confirmationGradeEvidence: false, basis: 'normalized-proof-ledger',
    });
    expect(report.findings[0].id).toBe('F-report');
    expect(report.proofLedger[0]).toMatchObject({
      findingId: 'F-report', technicalStatus: 'candidate', proofLevel: 'none',
    });
    expect(report.proofLedger[0].attempts).toHaveLength(1);
  });

  it('does not count terminal negative findings as unresolved reportability coverage', () => {
    const negative = finalizeFalsificationOutcome(finding(), {
      finding_id: 'F-report', trace_id: 'trace', survived: false,
      status: 'disproved', proofLevel: 'static', attempts: [],
      reportabilityBlocker: 'The asserted path is blocked in the bound source.',
    });

    const coverage = deriveAuditCoverage({ findings: [negative] });

    expect(coverage.findings.needsContext).toBe(0);
    expect(coverage.gaps.map((gap) => gap.code)).not.toContain('finding-context-unresolved');
  });

  it('rejects invalid persisted report envelopes and scope metadata at runtime', () => {
    expect(() => parseAuditReportV3({
      schemaVersion: '3.0', audit_id: 'audit', target: '/synthetic',
      timestamp: 'not-a-timestamp', scopeResolution: { explicit: true },
      coverageStatus: 'complete', coverage: {}, proofLedger: [], findings: [],
    })).toThrow();
  });

  it('counts probe coverage by executable plan identity and flags a missing repository preflight', () => {
    const first = probePlan('probe-a');
    const second = probePlan('probe-b');
    const coverage = deriveAuditCoverage({
      findings: [],
      invariantProbePlans: [first, second],
      // A duplicate callback for one plan must not hide the missing second
      // plan, and an absent repository probe is itself visible coverage loss.
      invariantProbeResults: [probeResult(first), probeResult(first)],
    });
    expect(coverage.invariantProbes.executed).toBe(1);
    expect(coverage.gaps.find((gap) => gap.code === 'invariant-probe-not-run')?.count).toBe(1);
    expect(coverage.gaps.find((gap) => gap.code === 'repository-execution-not-run')?.count).toBe(1);
    expect(coverage.status).toBe('partial');
  });

  it('does not call planner-runnable probes executable when the sealed harness admitted none', () => {
    const plan = probePlan('probe-unbound');
    const coverage = deriveAuditCoverage({
      findings: [],
      invariantProbePlans: [plan],
      admittedInvariantProbePlanIds: [],
      invariantProbeExecutionSkippedReason: 'sealed harness admitted no exact probe',
    });

    expect(coverage.invariantProbes).toMatchObject({ planned: 1, executable: 0, executed: 0 });
    expect(coverage.gaps.find((gap) => gap.code === 'invariant-probe-not-run')).toMatchObject({
      count: 1,
      detail: 'sealed harness admitted no exact probe',
    });
  });

  it('treats an attempted slot-graph extraction failure as blocking coverage loss', () => {
    const coverage = deriveAuditCoverage({
      findings: [],
      slotGraphFailureReason: 'extractor-failed',
    });

    expect(coverage.status).toBe('degraded');
    expect(coverage.gaps.find((gap) => gap.code === 'slot-graph-extraction-failed')).toMatchObject({
      phase: 'verification',
      blocking: true,
      count: 1,
    });
  });

  it('reports file-bound profile units filtered by an explicit scope', () => {
    const coverage = deriveAuditCoverage({
      findings: [],
      protocolContextScope: {
        schemaVersion: 1,
        explicitlyScoped: true,
        allowedFiles: ['src/Vault.sol'],
        fileBoundProviderUnits: 3,
        inScopeProviderUnits: 1,
        excludedFromProvider: 2,
        excludedUnitIds: ['search-area:2', 'specific-check:OFFCHAIN'],
      },
    });

    expect(coverage.protocolScope?.excludedFromProvider).toBe(2);
    expect(coverage.gaps.find((gap) => gap.code === 'protocol-context-scope-filtered')).toMatchObject({
      blocking: false,
      count: 2,
    });
  });

  it('treats a skipped repository probe as no audit work', () => {
    const coverage = deriveAuditCoverage({
      findings: [],
      repositoryExecutionProbe: {
        tool: 'none', command: [], status: 'skipped', failureKind: 'none',
        durationMs: 0, stdout: '', stderr: '', reason: 'sandbox unavailable',
      },
    });

    expect(coverage.status).toBe('degraded');
    expect(coverage.gaps.find((gap) => gap.code === 'no-audit-work')?.count).toBe(1);
  });

  it('treats a zero-test probe as blocking coverage loss', () => {
    const plan = probePlan('probe-empty');
    const empty = {
      ...probeResult(plan),
      status: 'failed' as const,
      failureKind: 'no-test-work' as const,
      stdout: 'No tests found in project!',
      reason: 'no invariant work executed',
    };
    const coverage = deriveAuditCoverage({
      findings: [],
      invariantProbePlans: [plan],
      invariantProbeResults: [empty],
    });

    expect(coverage.status).toBe('degraded');
    expect(coverage.gaps.find((gap) => gap.code === 'invariant-probe-no-work')).toMatchObject({
      blocking: true,
      count: 1,
    });
  });

  it('does not publish a legacy strong label as normalized execution proof', () => {
    const legacy = finding();
    legacy.proofLevel = 'deterministic';
    const report = buildAuditReportV3({
      auditId: 'audit', target: '/tmp/target', timestamp: '2026-08-17T00:00:00.000Z',
      protocolContextMode: 'projected',
      scopeResolution: null, coverage: deriveAuditCoverage({ findings: [legacy] }),
      findings: [legacy], body: {},
    });
    expect(report.proofCeiling.level).toBe('static');
    expect(report.protocolContextMode).toBe('projected');
    expect(report.proofLedger[0]).toMatchObject({
      technicalStatus: 'candidate',
      proofLevel: 'static',
    });
  });

  it('marks blueprint-only invariant work as partial coverage', () => {
    const blueprint = { ...probePlan('probe-blueprint'), executable: false, artifactKind: 'non-executable-blueprint' as const };
    const coverage = deriveAuditCoverage({ findings: [], invariantProbePlans: [blueprint] });
    expect(coverage.status).toBe('partial');
    expect(coverage.gaps.find((gap) => gap.code === 'invariant-probe-not-run')?.count).toBe(1);
  });

  it.each([
    'per-file-byte-limit',
    'corpus-byte-limit',
    'inspection-rejected',
  ] as const)('fails closed when explicit-scope source materialization omits a file: %s', (reason) => {
    const materialization = sourceMaterialization(reason);
    const coverage = deriveAuditCoverage({
      findings: [],
      repositoryExecutionProbe: repositoryProbe(),
      sourceMaterialization: materialization,
    });

    expect(coverage.status).toBe('degraded');
    expect(coverage.sourceMaterialization?.omittedPrimaryFiles).toEqual([
      { path: 'src/Omitted.sol', reason },
    ]);
    expect(coverage.gaps).toContainEqual(expect.objectContaining({
      code: 'primary-source-materialization-incomplete',
      phase: 'scope',
      blocking: true,
      count: 1,
    }));

    const report = buildAuditReportV3({
      auditId: `synthetic-materialization-${reason}`,
      target: 'synthetic',
      timestamp: '2026-09-10T00:00:00.000Z',
      protocolContextMode: 'projected',
      scopeResolution: null,
      coverage,
      findings: [],
      body: {},
    });
    expect(parseAuditReportV3(report).coverage.sourceMaterialization)
      .toEqual(materialization);
  });

  it('keeps complete source materialization free of a materialization gap', () => {
    const coverage = deriveAuditCoverage({
      findings: [],
      repositoryExecutionProbe: repositoryProbe(),
      sourceMaterialization: sourceMaterialization(),
    });

    expect(coverage.status).toBe('complete');
    expect(coverage.gaps.map((gap) => gap.code))
      .not.toContain('primary-source-materialization-incomplete');
  });

  it('rejects persisted materialization omissions without the matching degraded gap', () => {
    const coverage = deriveAuditCoverage({
      findings: [],
      repositoryExecutionProbe: repositoryProbe(),
      sourceMaterialization: sourceMaterialization('inspection-rejected'),
    });
    const report = buildAuditReportV3({
      auditId: 'synthetic-materialization-contract',
      target: 'synthetic',
      timestamp: '2026-09-10T00:00:00.000Z',
      protocolContextMode: 'projected',
      scopeResolution: null,
      coverage,
      findings: [],
      body: {},
    });
    report.coverage.gaps = [];

    expect(() => parseAuditReportV3(report)).toThrow(
      'omitted primary files require one matching blocking gap and degraded coverage',
    );
  });
});
