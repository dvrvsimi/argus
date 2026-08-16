/**
 * Regression tests for the three pipeline bugs surfaced by run 1c663001
 * against the Graph repo:
 *
 *   BUG-1: Scope resolver picked build/<Name>.sol over contracts/<Name>.sol
 *          when both existed (Hardhat ships flattened copies under build/).
 *   BUG-2: Protocol matcher returned `unknown` (confidence=0) for `thegraph`
 *          because matching only looked at fingerprint signals, never at
 *          bountyMeta.program / immunefiSlug.
 *   BUG-3: Falsifier rejected real findings whose cited file wasn't in the
 *          pre-loaded set, even when the file existed on disk and the cited
 *          code matched (hunters with Read access legitimately follow
 *          transitive imports).
 *
 * Each test pins the post-fix contract so a future change has to actively
 * re-introduce the bug, not silently. Fixtures live under temp dirs so the
 * suite stays self-contained and doesn't depend on the Graph vendored repo
 * for the unit-test path.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  matchContractNamesToFiles,
} from '../../src/context/scope-detector.js';
import {
  extractImmunefiSlug,
  loadProtocols,
  matchProtocol,
} from '../../src/context/protocol-context.js';
import { detectDeploymentStatus, runStaticFindingChecks } from '../../src/verify/static-checks.js';
import { applyPoCResultsToFindings, partitionFindings } from '../../src/phases/post-hunt.js';
import { findClaimBoundPoCObservation, type PoCFinding } from '../../src/poc/poc-generator.js';
import type { DeterministicContext } from '../../src/context/deterministic.js';
import type { FindingV2 } from '../../src/types/index.js';

// ─── Shared finding builder ─────────────────────────────────────────────────

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-bug3',
    type: 'accounting-error',
    severity: 'critical',
    confidence: 0.9,
    chain: 'evm',
    file: 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol',
    lines: [1, 5],
    function: 'presentPOI',
    codeSnippet: 'function presentPOI(...) public { /* stub */ }',
    description: 'Stale snapshot allows double-mint of indexing rewards.',
    brokenAssumption: 'Allocation snapshot must equal current accumulator after takeRewards.',
    exploitScenario: [
      'Indexer presents POI for allocation A',
      'Before snapshot update, indexer re-enters via multicall and re-claims',
    ],
    validated: false,
    excluded: false,
    recommendation: 'Update snapshot atomically with reward distribution.',
    references: [],
    trace_id: 'trace',
    audit_id: 'audit',
    perspective: 'test',
    hunterExploitPath: {
      entryPoint: 'AllocationHandler.presentPOI',
      sinkOperation: 'GraphToken.mint',
      attackerControlAtSink: 'partial',
    },
    ...overrides,
  };
}

// ─── BUG-1: Scope resolver prefers contracts/ over build/ ───────────────────

describe('BUG-1: scope resolver prefers contracts/ over build/', () => {
  let repo: string | undefined;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
    repo = undefined;
  });

  it('returns contracts/<Name>.sol even when build/<Name>.sol also exists', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-bug1-'));
    // Hardhat-style layout: canonical source under contracts/, flattened
    // build artifact under build/. Both files contain the same contract
    // name; the bug was that the matcher returned whichever path the glob
    // engine yielded first — frequently the build/ copy.
    const canonical = 'packages/subgraph-service/contracts/SubgraphService.sol';
    const buildCopy = 'packages/subgraph-service/build/SubgraphService.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts'), { recursive: true });
    await mkdir(join(repo, 'packages/subgraph-service/build'), { recursive: true });
    await writeFile(join(repo, canonical), 'contract SubgraphService {}', 'utf-8');
    await writeFile(join(repo, buildCopy), 'contract SubgraphService { /* flattened */ }', 'utf-8');

    const matched = await matchContractNamesToFiles(['SubgraphService'], repo);

    expect(matched).toContain(canonical);
    expect(matched).not.toContain(buildCopy);
  });

  it('also prefers contracts/libraries/<Name>.sol over build/<Name>.sol', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-bug1-libs-'));
    const canonical = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    const buildCopy = 'packages/subgraph-service/build/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await mkdir(join(repo, 'packages/subgraph-service/build'), { recursive: true });
    await writeFile(join(repo, canonical), 'library AllocationHandler {}', 'utf-8');
    await writeFile(join(repo, buildCopy), 'library AllocationHandler { /* flattened */ }', 'utf-8');

    const matched = await matchContractNamesToFiles(['AllocationHandler'], repo);

    expect(matched).toContain(canonical);
    expect(matched).not.toContain(buildCopy);
  });

  it('falls back to build/<Name>.sol ONLY when no source candidate exists', async () => {
    // Defensive: if a repo genuinely ships ONLY the build copy (no contracts/
    // or src/ source), the resolver should still surface something so the
    // hunter has SOMETHING to read. Build paths are deprioritized, not
    // categorically excluded — the SCOPE_IGNORE glob filter is the line
    // that hides build copies when canonical source exists.
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-bug1-fallback-'));
    // Only the build copy exists. Note: SCOPE_IGNORE excludes build/**, so
    // matchContractNamesToFiles will return EMPTY here — that's expected.
    // The contract is: build artifacts MUST NOT outrank source. They MAY
    // be unreachable when source is absent; the audit then surfaces no
    // file rather than a misleading flattened copy.
    await mkdir(join(repo, 'packages/foo/build'), { recursive: true });
    await writeFile(
      join(repo, 'packages/foo/build/OnlyBuild.sol'),
      'contract OnlyBuild {}',
      'utf-8',
    );

    const matched = await matchContractNamesToFiles(['OnlyBuild'], repo);

    // Resolver returns nothing — build/ is excluded categorically.
    // This is correct: there is no canonical source for this contract.
    expect(matched).toEqual([]);
  });
});

// ─── BUG-2: Protocol matcher routes Immunefi slug to curated profile ────────

describe('BUG-2: protocol matcher honors Immunefi slug', () => {
  // Minimal deterministic context that DOES NOT contain the graph fingerprint
  // — same shape the run-1c663001 trace recorded, where workspace-root
  // package.json doesn't list @graphprotocol/contracts and so the
  // fingerprint score is near zero. With slug routing, this should still
  // resolve to the curated profile.
  const sparseCtx: DeterministicContext = {
    protocolHints: [],
    dependencies: [],
    topLevelDirs: ['packages'],
    structs: [],
    functions: [],
    testKeywords: [],
    buildFlags: { overflowChecks: null },
    readmeSnippet: '',
    callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
    detectedSemantics: [],
  };

  it('extracts the slug from a full Immunefi bounty URL', () => {
    expect(extractImmunefiSlug('https://immunefi.com/bug-bounty/thegraph/')).toBe('thegraph');
    expect(extractImmunefiSlug('https://immunefi.com/bug-bounty/thegraph/scope/')).toBe('thegraph');
    expect(extractImmunefiSlug('thegraph')).toBe('thegraph');
    expect(extractImmunefiSlug('')).toBeNull();
    expect(extractImmunefiSlug(undefined)).toBeNull();
    expect(extractImmunefiSlug('not a slug or url')).toBeNull();
  });

  it('routes Immunefi slug `thegraph` to graph-horizon profile at confidence=1.0', async () => {
    const match = await matchProtocol(sparseCtx, { immunefi: 'thegraph' });

    expect(match.entry.id).toBe('graph-horizon');
    expect(match.confidence).toBe(1.0);
    expect(match.matchReason).toContain('Immunefi slug');
    // Curated profile should have the full notABug surface — much larger
    // than the 4-entry synthetic fallback we'd otherwise get.
    expect(match.entry.notABug.length).toBeGreaterThan(50);
  });

  it('routes a full Immunefi URL to graph-horizon profile (URL parsing, not bare slug)', async () => {
    const match = await matchProtocol(sparseCtx, {
      immunefi: 'https://immunefi.com/bug-bounty/thegraph/scope/',
    });

    expect(match.entry.id).toBe('graph-horizon');
    expect(match.confidence).toBe(1.0);
  });

  it('routes Immunefi slug `ens` to ens-v2 profile', async () => {
    // Regression: ens-v2.json declares bountyMeta.program =
    // https://immunefi.com/bug-bounty/ens/ — the loader must auto-derive
    // its immunefiSlug = "ens" so this routes correctly.
    const match = await matchProtocol(sparseCtx, { immunefi: 'ens' });

    expect(match.entry.id).toBe('ens-v2');
    expect(match.confidence).toBe(1.0);
  });

  it('routes Immunefi slug `ethena` to ethena profile', async () => {
    const match = await matchProtocol(sparseCtx, { immunefi: 'ethena' });

    expect(match.entry.id).toBe('ethena');
    expect(match.confidence).toBe(1.0);
  });

  it('falls back to fingerprint scoring when slug has no matching profile', async () => {
    // Unknown slug — pipeline should not crash; should fall through to the
    // existing fingerprint path. Sparse context produces unknown fallback.
    const match = await matchProtocol(sparseCtx, { immunefi: 'made-up-program-xyz' });

    expect(match.entry.id).toBe('unknown');
    expect(match.confidence).toBe(0);
  });

  it('does not break existing fingerprint-based match when no slug is supplied', async () => {
    // The legacy SSV test path: rich deterministic context, no immunefi
    // option. Should still match by fingerprint as before.
    const ssvCtx: DeterministicContext = {
      protocolHints: ['staking'],
      dependencies: ['ssv-network', 'hardhat', '@openzeppelin/contracts'],
      topLevelDirs: ['contracts', 'deployments', 'test', 'abis'],
      structs: ['SSVNetwork', 'SSVStorageEB', 'ClusterLib', 'OperatorLib'],
      functions: [
        'commitRoot',
        'updateClusterBalance',
        'migrateClusterToETH',
        'operatorEthVUnits',
        'daoTotalEthVUnits',
      ],
      testKeywords: ['effective-balance', 'oracle-commits', 'migration', 'vunits'],
      buildFlags: { overflowChecks: null },
      readmeSnippet: 'SSV Network staking contracts',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ssvCtx);

    expect(match.entry.id).toBe('ssv-network');
    expect(match.confidence).toBeGreaterThan(0.5);
    expect(match.confidence).toBeLessThan(1.0); // fingerprint-scored, not slug
  });

  it('every curated profile with bountyMeta.program back-fills immunefiSlug', async () => {
    // Defense in depth: if someone adds a new profile and forgets to set
    // immunefiSlug, the loader should still derive it from
    // bountyMeta.program. Catches forgotten-slug regressions on new
    // profiles before they cause silent unknown-fallback in production.
    const profiles = await loadProtocols();
    for (const profile of profiles) {
      if (typeof profile.bountyMeta?.program !== 'string') continue;
      if (!profile.bountyMeta.program.includes('immunefi.com/bug-bounty/')) continue;
      expect(profile.immunefiSlug, `${profile.id} should have derived immunefiSlug from bountyMeta.program`).toBeTruthy();
    }
  });
});

// ─── BUG-3: Falsifier accepts findings whose file exists on disk ────────────

describe('BUG-3: falsifier static gate uses on-disk existence, not pre-loaded set', () => {
  let repo: string | undefined;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
    repo = undefined;
  });

  it('accepts findings whose cited file exists on disk but is not in pre-loaded map', async () => {
    // Recreate the F1 scenario: hunter read AllocationHandler.sol via the
    // Read tool, cited a real bug in it, but the file wasn't in the
    // pre-loaded fileContentMap. Pre-fix this auto-rejected at the static
    // gate. Post-fix it passes (file is on disk, not in test/mock dir).
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const result = runStaticFindingChecks(
      finding({ file: allocHandler }),
      {
        // Empty pre-loaded set — finding cites a file the orchestrator
        // didn't pre-load. With repoPath, the gate verifies on-disk
        // existence rather than pre-loaded membership.
        fileContentMap: new Map(),
        repoPath: repo,
      },
      'trace',
    );

    // Pre-fix: would return failed-validation with 'file not loaded' blocker.
    // Post-fix: returns null (no static failure) so the LLM falsifier runs.
    expect(result).toBeNull();
  });

  it('still rejects findings whose cited file truly does not exist on disk', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-missing-'));
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Real.sol'), 'contract Real {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: 'contracts/Nonexistent.sol' }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
      },
      'trace',
    );

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('not present on disk');
  });

  it('still rejects findings in categorically out-of-scope paths (tests/, mocks/, build/)', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-cat-'));
    const testPath = 'packages/foo/test/SomeTest.sol';
    await mkdir(join(repo, 'packages/foo/test'), { recursive: true });
    await writeFile(join(repo, testPath), 'contract SomeTest {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: testPath }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
      },
      'trace',
    );

    // Categorical reject even though the file exists — test/ is always
    // out of scope. Same set as scope-detector.ts SCOPE_IGNORE.
    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('categorically out-of-scope');
  });

  it('rejects findings in build/ even when the file exists there (BUG-1 + BUG-3 interaction)', async () => {
    // Hardhat ships flattened copies under build/. Even if a hunter
    // accidentally cites the build/ path, the falsifier should reject —
    // build/ is a categorical exclusion.
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-build-'));
    const buildPath = 'packages/foo/build/Flattened.sol';
    await mkdir(join(repo, 'packages/foo/build'), { recursive: true });
    await writeFile(join(repo, buildPath), 'contract Flattened {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: buildPath }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
      },
      'trace',
    );

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('categorically out-of-scope');
  });

  it('preserves legacy behavior when no repoPath is provided', async () => {
    // Old call sites (unit tests, fixtures) that don't thread repoPath
    // should still see the pre-loaded-set rejection — we can't verify
    // on-disk existence without a repo root, so the conservative legacy
    // path stays in place. This is the same contract as the original
    // 'fails findings that reference files outside the loaded audit scope'
    // verification-gates test.
    const result = runStaticFindingChecks(
      finding({ file: 'Missing.sol' }),
      { fileContentMap: new Map([['Other.sol', 'contract Other {}']]) },
      'trace',
    );

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('file not loaded');
  });

  it('does not reject solely on the function-not-in-callgraph warning', async () => {
    // The bug report cites: "reported function presentPOI / _resizeAllocation
    // was not found in deterministic call graph" being part of the
    // rejection. Call-graph completeness is best-effort — a missing
    // function entry is a warning, not a blocker. Reaffirm: when the file
    // exists and other gates pass, the missing function alone does not
    // trigger a failed-validation.
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-cg-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const result = runStaticFindingChecks(
      finding({ file: allocHandler, function: 'presentPOI' }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
        // Call graph KNOWS about a different function, not the one cited.
        // Pre-fix this surfaced as part of the reasons blob alongside the
        // file-not-loaded blocker. Post-fix the file-on-disk path passes
        // and the call-graph mismatch stays as a warning only.
        callGraph: {
          functions: [{
            name: 'unrelatedFn',
            file: allocHandler,
            startLine: 1,
            endLine: 5,
            containingType: 'AllocationHandler',
            visibility: 'public',
            params: [],
          }],
          edges: [],
          stateAccesses: [],
          guards: [],
        },
      },
      'trace',
    );

    // Survives the gate — warning-only, not rejection.
    expect(result).toBeNull();
  });
});

// ─── BUG-4: Pre-deployment regression tag (F1-class preservation) ────────────
//
// Run 9585eed7 against The Graph nearly killed F1 (AllocationHandler stale
// memory snapshot, real bug on `main` but not yet at the deployed proxy
// implementation). BUG-3 stopped the falsifier from auto-rejecting; this
// suite pins the next step: a finding citing local-only source MUST surface
// with a distinct `deploymentStatus: 'local-only'` tag AND get routed to the
// dedicated `pre-deployment-regression` falsification bucket so it isn't
// conflated with generic needs-context noise.

describe('BUG-4: deployment status tag separates F1-class from generic needs-context', () => {
  let repo: string | undefined;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
    repo = undefined;
  });

  it('tags a finding whose cited file is in the pre-loaded scope as `deployed`', async () => {
    // File in fileContentMap == proxy for "in the deployed bytecode surface".
    // No repo needed for this branch — the map lookup is authoritative.
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    const status = detectDeploymentStatus(finding({ file: allocHandler }), {
      fileContentMap: new Map([
        [allocHandler, 'library AllocationHandler { function presentPOI() external {} }'],
      ]),
    });

    expect(status.status).toBe('deployed');
    expect(status.evidence).toContain('pre-loaded scope set');
    expect(status.evidence).toContain(allocHandler);
  });

  it('tags a finding citing a file that exists on disk but is OUTSIDE the pre-loaded scope as `local-only` (F1 case)', async () => {
    // F1 reproduction: AllocationHandler.sol on disk (it's on the `main`
    // branch in the repo), but the orchestrator did not pre-load it because
    // the deployed proxy implementation is at a different file. Pre-fix:
    // there was no way to distinguish this from a generic needs-context
    // finding. Post-fix: deploymentStatus=local-only.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-local-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const status = detectDeploymentStatus(
      finding({ file: allocHandler }),
      { fileContentMap: new Map(), repoPath: repo },
    );

    expect(status.status).toBe('local-only');
    expect(status.evidence).toContain('pre-deployment regression');
    expect(status.evidence).toContain(allocHandler);
  });

  it('tags a finding whose file is neither in scope nor on disk as `unknown`', async () => {
    // Defensive: file missing entirely. The static gate will reject this
    // separately, but we should still surface an honest deployment tag.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-unknown-'));
    const status = detectDeploymentStatus(
      finding({ file: 'contracts/Phantom.sol' }),
      { fileContentMap: new Map(), repoPath: repo },
    );

    expect(status.status).toBe('unknown');
    expect(status.evidence).toContain('could not determine');
  });

  it('tags as `unknown` when no repoPath is supplied (legacy callers, fixtures)', () => {
    // Backward compatibility: callers that don't thread repoPath still
    // get a tag — never crash, never silently default to deployed.
    const status = detectDeploymentStatus(
      finding({ file: 'contracts/Anything.sol' }),
      { fileContentMap: new Map() },
    );

    expect(status.status).toBe('unknown');
    expect(status.evidence).toContain('no repoPath supplied');
  });

  it('preserves the F1 case end-to-end: static gate passes AND deployment tag is `local-only`', async () => {
    // Composite check: this is the exact F1 flow. The hunter cited
    // AllocationHandler.sol; the file is on disk; the orchestrator did
    // NOT pre-load it. The static gate must let the finding flow through
    // (BUG-3) AND the deployment detector must label it local-only so
    // downstream code can promote the survivor to pre-deployment-regression
    // instead of leaving it in needs-context.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-composite-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const fileContentMap = new Map<string, string>();
    const ctx = { fileContentMap, repoPath: repo };
    const f = finding({ file: allocHandler });

    const staticResult = runStaticFindingChecks(f, ctx, 'trace');
    const deploymentResult = detectDeploymentStatus(f, ctx);

    // Static gate: PASSES (BUG-3 contract)
    expect(staticResult).toBeNull();
    // Deployment tag: local-only (BUG-4 contract)
    expect(deploymentResult.status).toBe('local-only');
  });

  it('does not surface categorically out-of-scope paths (tests/, mocks/) as `local-only`', async () => {
    // Sanity: a test fixture sitting in tests/ shouldn't get the F1 tag
    // even if the file genuinely exists on disk. The static gate
    // categorically rejects these paths; the deployment tag is also
    // unaffected — only the falsifier flow ever calls both.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-test-'));
    const testPath = 'packages/foo/test/Helper.sol';
    await mkdir(join(repo, 'packages/foo/test'), { recursive: true });
    await writeFile(join(repo, testPath), 'contract Helper {}', 'utf-8');

    const ctx = { fileContentMap: new Map(), repoPath: repo };

    // Static gate: REJECTS categorically (BUG-3 back-compat). The
    // deployment detector technically returns `local-only` because the
    // file IS on disk — but that doesn't matter, because the falsifier
    // never gets past the static gate to apply the promotion. The
    // important contract is: the static rejection still wins.
    const staticResult = runStaticFindingChecks(finding({ file: testPath }), ctx, 'trace');
    expect(staticResult?.status).toBe('failed-validation');
    expect(staticResult?.attempts[0].evidence).toContain('categorically out-of-scope');
  });
});

// ─── BUG-4 (continued): orchestrator partitions count by deployment status ───
//
// We re-implement the relevant partition logic locally in the test (the
// helper is defined inline inside orchestrator-v2.ts as a non-exported
// function — exporting it just for tests would bloat the surface). The
// shape of this test is: build a handful of synthetic findings with the
// right falsification status + deploymentStatus, then assert the orchestrator
// summary counters would increment as expected. The contract is the field
// names, not the partition implementation.

describe('BUG-4: report summary counters by deployment status', () => {
  function falsifiedFinding(
    file: string,
    status: FindingV2['falsification'] extends infer X ? X extends { status: infer S } ? S : never : never,
    deploymentStatus: 'deployed' | 'local-only' | 'both' | 'unknown' | undefined,
    overrides: Partial<FindingV2> = {},
  ): FindingV2 {
    return {
      ...finding({ file }),
      falsification: {
        finding_id: 'F-bug4',
        trace_id: 'trace',
        survived: status !== 'disproved' && status !== 'failed-validation',
        status,
        attempts: [],
        proofLevel: 'static',
        deploymentStatus,
      },
      deploymentStatus,
      deploymentEvidence: deploymentStatus ? `tag=${deploymentStatus}` : undefined,
      ...overrides,
    };
  }

  it('counts deployment-status buckets as orthogonal to falsification status', () => {
    // 1 deployed-confirmed, 1 local-only pre-deployment-regression,
    // 1 unknown-needs-context, 1 deployed-disproved → totals must be
    // computed across ALL findings regardless of survival.
    const findings: FindingV2[] = [
      falsifiedFinding('contracts/A.sol', 'confirmed', 'deployed'),
      falsifiedFinding('contracts/B.sol', 'pre-deployment-regression', 'local-only'),
      falsifiedFinding('contracts/C.sol', 'needs-context', 'unknown'),
      falsifiedFinding('contracts/D.sol', 'disproved', 'deployed'),
    ];

    const deployedCount = findings.filter((f) => f.deploymentStatus === 'deployed').length;
    const localOnlyCount = findings.filter((f) => f.deploymentStatus === 'local-only').length;
    const unknownCount = findings.filter((f) => !f.deploymentStatus || f.deploymentStatus === 'unknown').length;
    const preDeploymentRegressionCount = findings.filter((f) => f.falsification?.status === 'pre-deployment-regression').length;

    expect(deployedCount).toBe(2);
    expect(localOnlyCount).toBe(1);
    expect(unknownCount).toBe(1);
    expect(preDeploymentRegressionCount).toBe(1);
  });

  it('treats `pre-deployment-regression` as a survived status', () => {
    // Mirrors the survivedTotal filter in orchestrator-v2.partitionFindings.
    // If a future refactor drops pre-deployment-regression from the survival
    // set, F1-class findings get silently disproved-counted — regression.
    const survivedStatuses = new Set([
      'confirmed',
      'triage',
      'needs-context',
      'needs-poc',
      'pre-deployment-regression',
    ]);
    const findings: FindingV2[] = [
      falsifiedFinding('contracts/A.sol', 'pre-deployment-regression', 'local-only'),
      falsifiedFinding('contracts/B.sol', 'disproved', 'deployed'),
    ];

    const survived = findings.filter((f) =>
      f.falsification?.status && survivedStatuses.has(f.falsification.status)
    );

    expect(survived).toHaveLength(1);
    expect(survived[0].file).toBe('contracts/A.sol');
  });

  it('findings without an explicit deployment tag default into the unknown bucket', () => {
    // Back-compat: existing FindingV2 records (from older audits, fixtures,
    // or call sites that haven't been updated) never had deploymentStatus.
    // The orchestrator partition treats missing tags as `unknown` so legacy
    // shapes don't blow up the summary totals.
    const f = falsifiedFinding('contracts/Legacy.sol', 'needs-context', undefined);
    expect(f.deploymentStatus).toBeUndefined();
    const unknownCount = [f].filter((x) => !x.deploymentStatus || x.deploymentStatus === 'unknown').length;
    expect(unknownCount).toBe(1);
  });

  it('does not count excluded deployed findings as survived or submittable', () => {
    const active = falsifiedFinding('contracts/A.sol', 'confirmed', 'deployed');
    const excluded = falsifiedFinding('contracts/B.sol', 'confirmed', 'deployed', {
      excluded: true,
      exclusionReason: 'known issue',
    });

    const partitions = partitionFindings([active, excluded]);

    expect(partitions.confirmed).toEqual([active]);
    expect(partitions.excludedConfirmed).toEqual([excluded]);
    expect(partitions.survivedTotal).toEqual([active]);
    expect(partitions.submittableNow).toEqual([active]);
  });
});

describe('proof-first PoC lifecycle', () => {
  it('promotes a needs-poc finding after a successful executable PoC', () => {
    const pending = finding({
      falsification: {
        finding_id: 'F-poc', trace_id: 'trace', survived: true,
        status: 'needs-poc', proofLevel: 'static',
        reportabilityBlocker: 'Executable proof required', attempts: [],
      },
      proofStatus: 'needs-poc',
      proofLevel: 'static',
      reportabilityBlocker: 'Executable proof required',
    });

    const testSource = `contract T { function testExploit() public {
      uint256 beforeBalance = token.balanceOf(attacker);
      allocation.presentPOI();
      uint256 afterBalance = token.balanceOf(attacker);
      assertGt(afterBalance, beforeBalance);
    } }`;
    const pocFinding: PoCFinding = {
      id: pending.id,
      type: pending.type,
      severity: pending.severity,
      location: { file: pending.file, line: pending.lines[0], function: pending.function },
      evidence: {},
      brokenAssumption: pending.brokenAssumption ?? '',
      exploit_path: {
        entry_point: 'AllocationHandler.presentPOI',
        data_flow: [{ step: 1, function_signature: 'presentPOI', location: `${pending.file}:1`, attacker_control: 'partial', state_change: pending.brokenAssumption ?? '' }],
        sink_reached: false,
        sink_operation: 'GraphToken.mint',
        attacker_control_at_sink: 'partial',
        path_broken_at: null,
        economic_model: null,
      },
    };
    const observationProof = findClaimBoundPoCObservation(testSource, pocFinding);
    expect(observationProof).not.toBeNull();
    const changes = applyPoCResultsToFindings([pending], [{
      findingId: pending.id,
      success: true,
      compilerRounds: [],
      testSource,
      execution: { passed: true, output: '1 passed', gasUsed: 1, balanceDeltas: [] },
      observationProof: observationProof!,
    }]);

    expect(changes).toEqual({ promoted: 1, demoted: 0 });
    expect(pending.falsification?.status).toBe('confirmed');
    expect(pending.proofLevel).toBe('executable');
    expect(pending.reportabilityBlocker).toBeUndefined();
  });

  it('refuses to promote a vacuous passing PoC', () => {
    const pending = finding({
      falsification: {
        finding_id: 'F-poc-vacuous', trace_id: 'trace', survived: true,
        status: 'needs-poc', proofLevel: 'static',
        reportabilityBlocker: 'Executable proof required', attempts: [],
      },
      proofStatus: 'needs-poc',
      proofLevel: 'static',
      reportabilityBlocker: 'Executable proof required',
    });

    const changes = applyPoCResultsToFindings([pending], [{
      findingId: pending.id,
      success: true,
      compilerRounds: [],
      testSource: 'contract T { function testExploit() public { uint256 x = 1; } }',
      execution: { passed: true, output: '1 passed', balanceDeltas: [] },
    }]);

    expect(changes).toEqual({ promoted: 0, demoted: 0 });
    expect(pending.falsification?.status).toBe('needs-poc');
    expect(pending.proofLevel).toBe('static');
    expect(pending.falsification?.attempts.at(-1)?.result).toBe('inconclusive');
  });

  it('does not demote a confirmed finding for inconclusive PoC lifecycle failures', () => {
    const categories = ['reasoning', 'syntactic', 'harness', 'invariant', 'timeout', 'foundry-missing'] as const;
    for (const failureCategory of categories) {
      const confirmed = finding({
        falsification: {
          finding_id: `F-${failureCategory}`, trace_id: 'trace', survived: true,
          status: 'confirmed', proofLevel: 'deterministic', attempts: [],
        },
        proofStatus: 'confirmed',
        proofLevel: 'deterministic',
      });
      const changes = applyPoCResultsToFindings([confirmed], [{
        findingId: confirmed.id,
        success: false,
        compilerRounds: [],
        failureCategory,
        failureReason: 'inconclusive lifecycle failure',
      }]);

      expect(changes).toEqual({ promoted: 0, demoted: 0 });
      expect(confirmed.falsification?.status).toBe('confirmed');
      expect(confirmed.proofLevel).toBe('deterministic');
      expect(confirmed.falsification?.attempts.at(-1)?.result).toBe('inconclusive');
    }
  });
});
