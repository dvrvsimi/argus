import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import { resolveScopeDeclaration } from '../../src/context/scope-resolver.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { runVerificationPreflight } from '../../src/phases/verification-preflight.js';
import { writeAuditOutputs } from '../../src/report/output.js';
import { buildAuditReportV3, deriveAuditCoverage } from '../../src/report/schema-v3.js';
import { analyzeArithmeticBoundaryFacts } from '../../src/static-analysis/arithmetic-boundaries.js';
import { Tracer } from '../../src/trace/tracer.js';
import type { FileContent, FindingV2 } from '../../src/types/index.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';
import {
  finalizeFalsificationOutcome,
  invariantProbeAttemptRecord,
} from '../../src/verify/evidence-ledger.js';

describe('deterministic pipeline contract: scope to report', () => {
  let root = '';
  const previousPath = process.env.PATH;
  const previousRuntimeRoot = process.env.ARGUS_RUNTIME_ROOT;

  afterEach(async () => {
    process.env.PATH = previousPath;
    if (previousRuntimeRoot === undefined) delete process.env.ARGUS_RUNTIME_ROOT;
    else process.env.ARGUS_RUNTIME_ROOT = previousRuntimeRoot;
    if (root) await rm(root, { recursive: true, force: true });
    root = '';
  });

  it('keeps scope, structured facts, proof identity, reducer state, coverage, and outputs joined', async () => {
    root = await mkdtemp(join(tmpdir(), 'argus-pipeline-contract-'));
    const repo = join(root, 'repo');
    const bin = join(root, 'bin');
    const runtimeRoot = join(root, 'runtime');
    await mkdir(join(repo, 'src'), { recursive: true });
    await mkdir(join(repo, 'test'), { recursive: true });
    await mkdir(bin, { recursive: true });
    const source = [
      'contract Adapter {',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    uint256 capacity = vault.maxWithdraw(address(this));',
      '    return Math.mulDiv(amount, 1e18, capacity);',
      '  }',
      '}',
    ].join('\n');
    const testSource = 'contract ArithmeticTest { function test_zero_capacity() public {} }\n';
    await writeFile(join(repo, 'src/Adapter.sol'), source);
    await writeFile(join(repo, 'test/Arithmetic.t.sol'), testSource);
    await writeFile(join(repo, 'foundry.toml'), '[profile.default]\nsrc = "src"\ntest = "test"\n');
    const fakeForge = join(bin, 'forge');
    await writeFile(fakeForge, [
      '#!/bin/sh',
      'if [ "$1" = "build" ]; then echo "build complete"; exit 0; fi',
      'echo "test_zero_capacity ARGUS_ASSERT_ZERO_CAPACITY assertion failed"',
      'exit 1',
    ].join('\n'));
    await chmod(fakeForge, 0o755);
    process.env.PATH = `${bin}:${previousPath ?? ''}`;
    process.env.ARGUS_RUNTIME_ROOT = runtimeRoot;

    const scope = await resolveScopeDeclaration(repo, {
      source: 'pipeline-contract-test',
      kind: 'caller-globs',
      platform: 'unknown',
      includes: ['src/Adapter.sol'],
      evidenceIncludes: ['test/Arithmetic.t.sol', 'foundry.toml'],
      excludes: [],
      authoritative: true,
    });
    expect(scope.primaryFiles).toEqual(['src/Adapter.sol']);
    expect(scope.evidenceFiles).toEqual(expect.arrayContaining(['test/Arithmetic.t.sol', 'foundry.toml']));
    const policy = buildRepositoryAccessPolicy(repo, scope, new Set());
    const files: FileContent[] = [
      { path: 'src/Adapter.sol', content: source, chars: source.length },
      { path: 'test/Arithmetic.t.sol', content: testSource, chars: testSource.length },
      { path: 'foundry.toml', content: '[profile.default]\nsrc = "src"\ntest = "test"\n', chars: 45 },
    ];

    const [arithmeticFact] = analyzeArithmeticBoundaryFacts(files);
    expect(arithmeticFact.probeBinding.targetFunction).toBe('preview');

    const target: InvariantTarget = {
      id: 'lead-zero-capacity', source: 'lead',
      property: 'preview must not panic when downstream capacity is zero',
      type: 'hunter-candidate', critical: false,
      components: ['src/Adapter.sol', 'preview'], assets: [],
      accountingVariables: ['capacity'], entrypoints: ['src/Adapter.sol:preview'],
      expectedProbeType: 'unit', breakSignals: ['view-zero-denominator'],
      probeExecutableHint: arithmeticFact.probeBinding.assertionId,
    };
    const protocolMatch: ProtocolMatch = {
      entry: {
        id: 'pipeline-fixture', displayName: 'Pipeline Fixture', type: 'vault',
        fingerprint: {}, trustModel: 'test', invariants: [target.property],
        historicalExploitClasses: [], notABug: [], auditorHeuristics: [],
        executableProbes: [{
          name: 'zero capacity assertion',
          command: ['forge', 'test', '--match-path', 'test/Arithmetic.t.sol'],
          reason: 'Runs the exact zero-capacity boundary assertion.',
          expectedTests: ['test_zero_capacity'],
          assertionIds: ['ARGUS_ASSERT_ZERO_CAPACITY'],
          proofPolarity: 'failure-proves-violation',
          targetIds: [target.id],
          targetFiles: ['src/Adapter.sol'],
        }],
      },
      genericEntry: null, confidence: 1, matchReason: 'fixture', relevantExploits: [],
      overflowChecksEnabled: null, readmeSnippet: '',
    };
    const executionContext = await createTargetExecutionContext();
    let preflight;
    try {
      preflight = await runVerificationPreflight({
        auditId: 'pipeline-contract', repoPath: repo, chain: 'evm',
        invariantTargets: [target], protocolMatch, files,
        allRepoFiles: files.map((file) => file.path), allowTargetExecution: true,
        executionContext, accessPolicy: policy,
        generatedProbeOutputDir: join(root, 'generated-probes'),
      });
    } finally {
      await executionContext.dispose();
    }
    expect(preflight.executionProbe.status).toBe('passed');
    expect(preflight.invariantProbeRun.results).toHaveLength(1);
    const [probe] = preflight.invariantProbeRun.results;
    expect(probe.verification.verdict).toBe('claim-supported');

    const finding: FindingV2 = {
      id: 'F-pipeline', claimId: 'claim-pipeline', invariantTargetId: target.id,
      type: 'arithmetic-boundary', severity: 'medium', confidence: 0.9,
      chain: 'evm', file: 'src/Adapter.sol', lines: [2, 4], function: 'preview',
      codeSnippet: 'Math.mulDiv(amount, 1e18, capacity)', description: 'zero capacity panics',
      brokenAssumption: target.property, exploitScenario: ['call preview at zero capacity'],
      prerequisites: [], recommendation: 'guard zero capacity', references: [],
      validated: false, excluded: false, trace_id: 'trace', audit_id: 'pipeline-contract',
      perspective: 'precision-boundaries',
    };
    const probeRecord = invariantProbeAttemptRecord(finding, probe);
    const reducedFinding = finalizeFalsificationOutcome(finding, {
      finding_id: finding.id, trace_id: finding.trace_id, survived: true,
      status: 'needs-poc', proofLevel: 'static', attempts: [],
    }, [probeRecord]);
    expect(reducedFinding.derived).toMatchObject({
      technical: 'confirmed', status: 'confirmed', verdictBasis: 'execution-artifact',
    });

    const coverage = deriveAuditCoverage({
      repositoryExecutionProbe: preflight.executionProbe,
      invariantProbePlans: preflight.invariantProbeRun.plans,
      invariantProbeResults: preflight.invariantProbeRun.results,
      findings: [reducedFinding],
    });
    expect(coverage.status).toBe('complete');
    const jsonReport = buildAuditReportV3({
      auditId: 'pipeline-contract', target: repo, timestamp: '2026-08-17T00:00:00.000Z',
      scopeResolution: scope, coverage, findings: [reducedFinding],
      body: { arithmeticFacts: [arithmeticFact] },
    });
    const tracer = new Tracer();
    const rootSpan = tracer.startSpan('audit', 'pipeline-contract');
    tracer.endSpan(rootSpan, { coverage_status: coverage.status });
    const outputs = await writeAuditOutputs({
      auditId: 'pipeline-contract',
      outputPath: join(root, 'artifacts', 'pipeline-contract.md'),
      markdown: '# Pipeline Contract\n', jsonReport,
      metrics: { coverage }, tracer,
    });
    const persisted = JSON.parse(await readFile(outputs.jsonPath, 'utf-8'));
    expect(persisted).toMatchObject({
      schemaVersion: '3.0', coverageStatus: 'complete', audit_id: 'pipeline-contract',
    });
    expect(persisted.scopeResolution.primaryFiles).toEqual(['src/Adapter.sol']);
    expect(persisted.proofLedger[0].attemptIds).toEqual(reducedFinding.proofAttempts?.map((attempt) => attempt.id));
  });
});
