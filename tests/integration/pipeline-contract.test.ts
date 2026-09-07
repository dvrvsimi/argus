import { createHash } from 'node:crypto';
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
import type {
  TargetSandboxBackend,
  TargetSandboxRequest,
  TargetSandboxResult,
} from '../../src/inspection/target-sandbox.js';
import type { SandboxExecutionHarness } from '../../src/verify/execution.js';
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
    const fakeCompiler = join(bin, 'solc');
    await writeFile(fakeForge, [
      '#!/bin/sh',
      'if [ "$1" = "build" ]; then echo "build complete"; exit 0; fi',
      'echo "test_zero_capacity ARGUS_ASSERT_ZERO_CAPACITY assertion failed"',
      'exit 1',
    ].join('\n'));
    await chmod(fakeForge, 0o755);
    await writeFile(fakeCompiler, '#!/bin/sh\nexit 0\n');
    await chmod(fakeCompiler, 0o755);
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
    const harnessRoot = join(root, 'argus-harness');
    await mkdir(join(harnessRoot, 'src'), { recursive: true });
    await mkdir(join(harnessRoot, 'test'), { recursive: true });
    await writeFile(join(harnessRoot, 'src/Adapter.sol'), source);
    await writeFile(join(harnessRoot, 'test/Arithmetic.t.sol'), testSource);
    await writeFile(join(harnessRoot, 'foundry.toml'), '[profile.default]\nsrc = "src"\ntest = "test"\n');
    const targetHash = createHash('sha256').update('target\0').update(source).update(testSource).digest('hex');
    const harnessHash = createHash('sha256').update('harness\0').update(source).update(testSource).digest('hex');
    const resultFor = (request: TargetSandboxRequest): TargetSandboxResult => {
      const test = request.args[0] === 'test';
      const stdout = test
        ? JSON.stringify({ 'test/Arithmetic.t.sol:ArithmeticTest': { test_results: {
          'test_zero_capacity()': { status: 'Failure', reason: 'ARGUS_ASSERT_ZERO_CAPACITY assertion failed' },
        } } })
        : 'build complete\n';
      return {
        sandboxed: true,
        status: test ? 'failed' : 'ok', code: test ? 1 : 0, signal: null,
        stdout,
        stderr: '', stdoutBytes: Buffer.byteLength(stdout), stderrBytes: 0,
        stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
        targetHashBefore: targetHash, targetHashAfter: targetHash,
        harnessHashBefore: harnessHash, harnessHashAfter: harnessHash,
        executableSha256: '1'.repeat(64), profileSha256: '2'.repeat(64),
        invocationSha256: '3'.repeat(64), environmentSha256: '4'.repeat(64),
        rootManifest: (['target', 'harness', 'build', 'scratch', 'evidence'] as const).map((role, index) => ({
          role,
          path: role === 'target' ? request.targetRoot : role === 'harness' ? request.harnessRoot :
            role === 'build' ? request.buildRoot : role === 'scratch' ? request.scratchRoot : request.evidenceRoot,
          dev: 1, ino: index + 1,
        })),
        toolchainManifest: [
          { path: fakeForge, sha256: '5'.repeat(64), dev: 1, ino: 6 },
          { path: fakeCompiler, sha256: '6'.repeat(64), dev: 1, ino: 7 },
        ],
        profileDependencyManifest: [{ path: '/synthetic/dyld-support.sb', sha256: '7'.repeat(64), dev: 1, ino: 8 }],
        evidence: [{
          path: join(request.evidenceRoot, 'stdout.bin'), media: 'stdout',
          sha256: createHash('sha256').update(stdout).digest('hex'), bytes: Buffer.byteLength(stdout),
        }],
        diagnostic: test ? 'sandbox-process-failed' : 'complete',
      };
    };
    const sandboxRequests: TargetSandboxRequest[] = [];
    const sandboxBackend: TargetSandboxBackend = {
      platform: 'darwin-sandbox-exec',
      run: async (request) => {
        sandboxRequests.push(request);
        return resultFor(request);
      },
    };
    const executionContext = await createTargetExecutionContext(process.env, { sandboxBackend });
    const sandboxHarness: SandboxExecutionHarness = {
      targetRoot: repo,
      targetIdentity: {
        expectedSha256: targetHash, verifySha256: async () => targetHash,
        deniedMetadataPaths: Object.freeze(['lib/synthetic/.git']),
      },
      harnessRoot,
      harnessIdentity: { expectedSha256: harnessHash, verifySha256: async () => harnessHash },
      foundry: {
        forgePath: fakeForge, forgeSha256: '5'.repeat(64),
        compilerPath: fakeCompiler, compilerSha256: '6'.repeat(64),
      },
      harnessFiles: ['foundry.toml', 'src/Adapter.sol', 'test/Arithmetic.t.sol'],
      foundryTestContracts: ['ArithmeticTest'],
      async createRunRoots() {
        const runRoot = await mkdtemp(join(root, 'sandbox-run-'));
        const buildRoot = join(runRoot, 'build');
        const scratchRoot = join(runRoot, 'scratch');
        const evidenceRoot = join(runRoot, 'evidence');
        await Promise.all([buildRoot, scratchRoot, evidenceRoot].map((path) => mkdir(path, { mode: 0o700 })));
        return { buildRoot, scratchRoot, evidenceRoot };
      },
    };
    let preflight;
    try {
      preflight = await runVerificationPreflight({
        auditId: 'pipeline-contract', repoPath: repo, chain: 'evm',
        invariantTargets: [target], protocolMatch, files,
        allRepoFiles: files.map((file) => file.path), allowTargetExecution: true,
        executionContext, sandboxHarness, accessPolicy: policy,
        generatedProbeOutputDir: join(root, 'generated-probes'),
      });
    } finally {
      await executionContext.dispose();
    }
    expect(preflight.executionProbe.status).toBe('passed');
    expect(preflight.invariantProbeRun.results).toHaveLength(1);
    expect(sandboxRequests).toHaveLength(2);
    expect(sandboxRequests.map((request) => request.args[0])).toEqual(['build', 'test']);
    expect(sandboxRequests[1].args).toContain('--json');
    expect(sandboxRequests.every((request) =>
      request.targetIdentity.deniedMetadataPaths?.join(',') === 'lib/synthetic/.git'
    )).toBe(true);
    expect(sandboxRequests.every((request) =>
      request.command === fakeForge &&
      request.targetRoot === repo &&
      request.harnessRoot === harnessRoot &&
      request.args.includes('--offline') &&
      request.args.includes(fakeCompiler)
    )).toBe(true);
    expect(sandboxRequests[0].buildRoot).not.toBe(sandboxRequests[1].buildRoot);
    const [probe] = preflight.invariantProbeRun.results;
    expect(probe.verification.verdict).toBe('claim-supported');

    const finding: FindingV2 = {
      id: 'F-pipeline', claimId: 'claim-pipeline', invariantTargetId: target.id,
      type: 'integer-underflow', severity: 'medium', confidence: 0.9,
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
      protocolContextMode: 'legacy-full',
      scopeResolution: {
        source: scope.declaration.source,
        platform: scope.declaration.platform,
        explicit: true,
        declaration_kind: scope.declaration.kind,
        in_scope: scope.primaryFiles,
        out_of_scope: scope.excludedFiles,
        evidence_files: scope.evidenceFiles,
        diagnostics: scope.diagnostics,
      },
      coverage,
      findings: [reducedFinding],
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
    expect(persisted.scopeResolution.in_scope).toEqual(['src/Adapter.sol']);
    expect(persisted.proofLedger[0].attemptIds).toEqual(reducedFinding.proofAttempts?.map((attempt) => attempt.id));
    const persistedAttempt = persisted.proofLedger[0].attempts[0];
    expect(persistedAttempt.result.binding.harnessHash).toBe(harnessHash);
    expect(persistedAttempt.result.artifact.evidenceRefs).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: 'sandbox-stdout', hash: expect.stringMatching(/^[a-f0-9]{64}$/u) }),
    ]));
  });
});
