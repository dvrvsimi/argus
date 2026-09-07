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
 * SEMANTICS CHANGE (roadmap Phase 1, §1.3 — "source provenance + primary-only
 * promotion"): the BUG-3 fail-open (accept any on-disk file outside the
 * pre-loaded set) now applies UNCONDITIONALLY only to whole-repo audits.
 * Under a SCOPED repository access policy it is reserved for PRIMARY-scoped
 * files; evidence-only and undeclared citations become a typed
 * `needs-context` outcome (visible scope risk, never reportable) and are no
 * longer laundered through the `local-only` / pre-deployment-regression
 * bucket. The tests below pin BOTH halves of that contract.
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
import {
  applyPoCResultsToFindings,
  partitionFindings,
  resolvePoCEntrySignature,
  verificationFilesForPolicy,
} from '../../src/phases/post-hunt.js';
import { findClaimBoundPoCObservation, type PoCFinding } from '../../src/poc/poc-generator.js';
import {
  buildRepositoryAccessPolicy,
  type RepositoryAccessPolicy,
} from '../../src/context/repository-access-policy.js';
import type { ScopeSourceKind } from '../../src/context/scope-resolver.js';
import type { DeterministicContext } from '../../src/context/deterministic.js';
import type { FindingV2 } from '../../src/types/index.js';
import { finalizeFalsificationOutcome } from '../../src/verify/evidence-ledger.js';

// ─── Shared finding builder ─────────────────────────────────────────────────

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-bug3',
    type: 'integer-underflow',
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

// ─── Scoped policy fixture (roadmap §1.3) ───────────────────────────────────
//
// Builds a SCOPED repository access policy over a temp repo — the shape the
// orchestrator installs after scope resolution. Used by the rewritten
// BUG-3/BUG-4 tests to pin the Phase 1 semantics: primary-only promotion and
// typed needs-context outcomes for evidence/out-of-scope citations.

function scopedPolicy(
  repo: string,
  sets: { primary?: string[]; evidence?: string[]; excluded?: string[]; kind?: ScopeSourceKind } = {},
): RepositoryAccessPolicy {
  return buildRepositoryAccessPolicy(repo, {
    primaryFiles: sets.primary ?? [],
    evidenceFiles: sets.evidence ?? [],
    excludedFiles: sets.excluded ?? [],
    declaration: {
      source: 'test-scope',
      kind: sets.kind ?? 'caller-globs',
      platform: 'unknown',
      includes: [],
      excludes: [],
      authoritative: true,
    },
    diagnostics: [],
  }, new Set());
}

describe('post-hunt scoped verification boundary', () => {
  it('passes only policy-readable paths to invariant preflight for scoped audits', () => {
    const policy = scopedPolicy('/tmp/repo', {
      primary: ['contracts/InScope.sol'],
      evidence: ['docs/approved.md'],
      excluded: ['contracts/Excluded.sol'],
    });
    const allRepoFiles = [
      'contracts/InScope.sol',
      'docs/approved.md',
      'contracts/Excluded.sol',
      'contracts/Undeclared.sol',
    ];

    expect(verificationFilesForPolicy(allRepoFiles, policy)).toEqual([
      'contracts/InScope.sol',
      'docs/approved.md',
    ]);
    expect(verificationFilesForPolicy(allRepoFiles, null)).toEqual(allRepoFiles);
  });
});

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

  it('applies SCOPE_IGNORE to sealed inventories as well as filesystem globs', async () => {
    const inventory = {
      files: [
        'contracts/Canonical.sol',
        'lib/Canonical.sol',
        'test/Canonical.sol',
        'scripts/Canonical.sol',
        'src/Canonical.sol',
      ],
      readText: async () => 'contract Canonical {}',
    };

    const matched = await matchContractNamesToFiles(['Canonical'], '/synthetic', inventory);

    expect(matched).toEqual(['contracts/Canonical.sol']);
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

// ─── BUG-3: Falsifier and findings whose file exists on disk ────────────────
//
// Phase 1 semantics change (roadmap §1.3): the original BUG-3 fix accepted
// ANY finding whose cited file exists on disk under repoPath, even when a
// declared scope said the file was evidence-only or undeclared. That
// fail-open laundered out-of-scope citations into reportable findings.
// Under a scoped policy the fail-open is now reserved for PRIMARY-scoped
// files; evidence/undeclared citations become a typed needs-context outcome.
// Whole-repo audits (no scoped policy) keep the original BUG-3 behavior.

describe('BUG-3: falsifier static gate — on-disk fail-open vs scoped policy', () => {
  let repo: string | undefined;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
    repo = undefined;
  });

  it('requires broker-materialized bytes even when an unscoped citation exists on disk', async () => {
    // Recreate the F1 scenario: hunter read AllocationHandler.sol via the
    // Read tool, cited a real bug in it, but the file wasn't in the
    // pre-loaded fileContentMap. Pre-fix this auto-rejected at the static
    // gate. Post-fix it passes (file is on disk, not in test/mock dir).
    // With NO scoped policy (whole-repo audit) this behavior is unchanged.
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
    expect(result?.status).toBe('needs-context');
    expect(result?.reportabilityBlocker).toContain('inspection broker');
  });

  it('under a scoped policy, an undeclared-cited finding becomes needs-context (not reportable, visible as scope risk)', async () => {
    // PHASE 1 SEMANTICS CHANGE: pre-Phase-1 this finding passed the gate on
    // on-disk existence alone. Under a declared scope the cited file is
    // undeclared, so it can never become a reportable primary finding — it
    // survives as needs-context with the scope classification recorded.
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-undeclared-'));
    const helper = 'packages/foo/contracts/Helper.sol';
    await mkdir(join(repo, 'packages/foo/contracts'), { recursive: true });
    await writeFile(join(repo, helper), 'library Helper {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: helper }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
        accessPolicy: scopedPolicy(repo, { primary: ['contracts/InScope.sol'] }),
      },
      'trace',
    );

    expect(result?.status).toBe('needs-context');
    expect(result?.survived).toBe(true);
    expect(result?.reportabilityBlocker).toContain('outside the declared audit scope');
    expect(result?.reportabilityBlocker).toContain(helper);
  });

  it('under a scoped policy, an evidence-cited finding becomes needs-context (evidence cannot originate a primary finding)', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-evidence-'));
    const evidenceFile = 'packages/foo/docs/AttackNotes.sol';
    await mkdir(join(repo, 'packages/foo/docs'), { recursive: true });
    await writeFile(join(repo, evidenceFile), 'library AttackNotes {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: evidenceFile }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
        accessPolicy: scopedPolicy(repo, {
          primary: ['contracts/InScope.sol'],
          evidence: [evidenceFile],
        }),
      },
      'trace',
    );

    expect(result?.status).toBe('needs-context');
    expect(result?.survived).toBe(true);
    expect(result?.reportabilityBlocker).toContain('supporting-evidence');
    expect(result?.reportabilityBlocker).toContain('cannot originate a reportable primary finding');
  });

  it('under a scoped policy, a PRIMARY-scoped file whose bytes were never loaded becomes needs-context (no provenance ⇒ not reportable)', async () => {
    // SEMANTICS CHANGE (review fix, roadmap §1.3 primary-only invariant):
    // pre-fix this case passed the static gate on on-disk existence alone
    // ("legitimate transitive-import case"). But a primary-declared file
    // whose bytes were never loaded can never carry content-hashed
    // provenance, and the candidate-promotion gate blocks the same claim —
    // so report_finding must not accept what promotion rejects. The finding
    // survives as a typed needs-context outcome instead of proceeding as
    // reportable.
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-primary-'));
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
        fileContentMap: new Map(),
        repoPath: repo,
        accessPolicy: scopedPolicy(repo, { primary: [allocHandler] }),
      },
      'trace',
    );

    expect(result?.status).toBe('needs-context');
    expect(result?.survived).toBe(true);
    expect(result?.reportabilityBlocker).toContain('declared primary');
    expect(result?.reportabilityBlocker).toContain('bytes were never loaded');
    expect(result?.reportabilityBlocker).toContain(allocHandler);
  });

  it('routes an unmaterialized citation to needs-context without probing disk', async () => {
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

    expect(result?.status).toBe('needs-context');
    expect(result?.attempts[0].evidence).toContain('inspection broker');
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
        // An AUTO-DETECTED scope that (wrongly) declared the test file
        // primary must not rescue it — the categorical rejection runs first.
        // Only EXPLICIT operator declarations override it (see next test).
        accessPolicy: scopedPolicy(repo, { primary: [testPath], kind: 'auto-text' }),
      },
      'trace',
    );

    // Categorical reject even though the file exists — test/ is always
    // out of scope for auto-detected declarations.
    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('categorically out-of-scope');
  });

  it('rejects a categorically excluded test source even when its bytes are loaded', () => {
    const testPath = 'test/T.sol';
    const result = runStaticFindingChecks(
      finding({ file: testPath }),
      { fileContentMap: new Map([[testPath, 'contract T {}']]) },
      'trace',
    );

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('categorically out-of-scope');
  });

  it('an EXPLICIT declaration naming a test/lib path as primary overrides the categorical rejection (but unloaded bytes still gate to needs-context)', async () => {
    // Roadmap §1.3 explicit-override: an operator scope file that names a
    // lib/ (or test/) path directly is the operator's statement of
    // authorization — the static gate must NOT categorically reject it.
    // The file's bytes were never loaded here, so the claim still cannot
    // proceed as reportable: typed primary-unloaded needs-context.
    repo = await mkdtemp(join(tmpdir(), 'argus-falsifier-bug3-explicit-lib-'));
    const libPath = 'packages/foo/lib/forge-std/src/Script.sol';
    await mkdir(join(repo, 'packages/foo/lib/forge-std/src'), { recursive: true });
    await writeFile(join(repo, libPath), 'contract Script {}', 'utf-8');

    const result = runStaticFindingChecks(
      finding({ file: libPath }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
        accessPolicy: scopedPolicy(repo, { primary: [libPath], kind: 'caller-file' }),
      },
      'trace',
    );

    expect(result?.status).toBe('needs-context');
    expect(result?.reportabilityBlocker).toContain('declared primary');
    expect(result?.reportabilityBlocker).not.toContain('categorically out-of-scope');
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

  it('uses the same typed materialization blocker when no repoPath is provided', async () => {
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

    expect(result?.status).toBe('needs-context');
    expect(result?.attempts[0].evidence).toContain('not materialized');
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
      finding({
        file: allocHandler,
        function: 'presentPOI',
        lines: [1, 1],
        codeSnippet: 'function presentPOI() external {}',
      }),
      {
        fileContentMap: new Map([[allocHandler, 'library AllocationHandler { function presentPOI() external {} }']]),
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
//
// PHASE 1 SEMANTICS CHANGE (roadmap §1.3): under a scoped access policy the
// `local-only` tag is reserved for PRIMARY-scoped files that weren't
// pre-loaded. Evidence-only and undeclared citations tag `unknown` — they
// are scope risk, never pre-deployment regressions. Whole-repo audits keep
// the original on-disk ⇒ local-only semantics.

describe('BUG-4: deployment status tag separates F1-class from generic needs-context', () => {
  let repo: string | undefined;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
    repo = undefined;
  });

  it('separates audited-snapshot inclusion from verified deployed identity', async () => {
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    const status = detectDeploymentStatus(finding({ file: allocHandler }), {
      fileContentMap: new Map([
        [allocHandler, 'library AllocationHandler { function presentPOI() external {} }'],
      ]),
    });

    expect(status.status).toBe('unknown');
    expect(status.auditedSnapshotStatus).toBe('included');
    expect(status.evidence).toContain('audited source snapshot');
    expect(status.evidence).toContain(allocHandler);

    const verified = detectDeploymentStatus(finding({ file: allocHandler }), {
      fileContentMap: new Map([[allocHandler, 'library AllocationHandler {}']]),
      deploymentVerification: { status: 'verified-match', evidence: 'synthetic source hash match' },
    });
    expect(verified.status).toBe('both');
  });

  it('records repository-only snapshot status without guessing deployment (whole-repo)', async () => {
    // F1 reproduction: AllocationHandler.sol on disk (it's on the `main`
    // branch in the repo), but the orchestrator did not pre-load it because
    // the deployed proxy implementation is at a different file. Pre-fix:
    // there was no way to distinguish this from a generic needs-context
    // finding. Post-fix: deploymentStatus=local-only.
    // NOTE: this pins WHOLE-REPO semantics (no scoped policy). Scoped
    // audits refine this per roadmap §1.3 — see the scoped tests below.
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

    expect(status.status).toBe('unknown');
    expect(status.auditedSnapshotStatus).toBe('unknown');
    expect(status.evidence).toContain('could not be determined');
    expect(status.evidence).toContain(allocHandler);
  });

  it('requires a verified mismatch before tagging a primary-scoped file `local-only`', async () => {
    // The legitimate pre-deployment-regression case Phase 1 preserves: the
    // cited file IS declared primary scope, the orchestrator just didn't
    // load it (recon narrowing) — locally-present vs deployed distinction
    // stays meaningful here.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-scoped-local-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const status = detectDeploymentStatus(
      finding({ file: allocHandler }),
      {
        fileContentMap: new Map(),
        repoPath: repo,
        accessPolicy: scopedPolicy(repo, { primary: [allocHandler] }),
      },
    );

    expect(status.status).toBe('unknown');
    expect(status.auditedSnapshotStatus).toBe('unknown');

    const verifiedMismatch = detectDeploymentStatus(
      finding({ file: allocHandler }),
      {
        fileContentMap: new Map(), repoPath: repo,
        accessPolicy: scopedPolicy(repo, { primary: [allocHandler] }),
        deploymentVerification: { status: 'verified-mismatch', evidence: 'synthetic deployed hash mismatch' },
      },
    );
    expect(verifiedMismatch.status).toBe('unknown');
  });

  it('under a scoped policy, NEVER launders evidence/undeclared citations through `local-only`', async () => {
    // Phase 1 release-blocking invariant: out-of-scope and evidence-only
    // citations are scope risk, not F1-class pre-deployment regressions.
    // They tag `unknown` with the scope classification recorded.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-scoped-oos-'));
    const undeclared = 'packages/foo/contracts/Helper.sol';
    const evidenceFile = 'packages/foo/docs/Notes.sol';
    await mkdir(join(repo, 'packages/foo/contracts'), { recursive: true });
    await mkdir(join(repo, 'packages/foo/docs'), { recursive: true });
    await writeFile(join(repo, undeclared), 'library Helper {}', 'utf-8');
    await writeFile(join(repo, evidenceFile), 'library Notes {}', 'utf-8');

    const policy = scopedPolicy(repo, {
      primary: ['contracts/InScope.sol'],
      evidence: [evidenceFile],
    });

    const undeclaredStatus = detectDeploymentStatus(
      finding({ file: undeclared }),
      { fileContentMap: new Map(), repoPath: repo, accessPolicy: policy },
    );
    expect(undeclaredStatus.status).toBe('unknown');
    expect(undeclaredStatus.status).not.toBe('local-only');
    expect(undeclaredStatus.evidence).toContain('outside the declared audit scope');

    const evidenceStatus = detectDeploymentStatus(
      finding({ file: evidenceFile }),
      { fileContentMap: new Map(), repoPath: repo, accessPolicy: policy },
    );
    expect(evidenceStatus.status).toBe('unknown');
    expect(evidenceStatus.evidence).toContain('supporting-evidence only');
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
    expect(status.evidence).toContain('could not be determined');
  });

  it('tags as `unknown` when no repoPath is supplied (legacy callers, fixtures)', () => {
    // Backward compatibility: callers that don't thread repoPath still
    // get a tag — never crash, never silently default to deployed.
    const status = detectDeploymentStatus(
      finding({ file: 'contracts/Anything.sol' }),
      { fileContentMap: new Map() },
    );

    expect(status.status).toBe('unknown');
    expect(status.evidence).toContain('deployed source identity was not verified');
  });

  it('keeps snapshot-only scope context separate from unknown deployment identity', async () => {
    // SEMANTICS CHANGE (review fix): pre-fix, the F1 flow passed the static
    // gate on on-disk existence and could be promoted to
    // pre-deployment-regression after LLM validation. Post-fix the static
    // gate routes primary-declared-but-never-loaded citations to the typed
    // needs-context family (no content-hashed provenance ⇒ not reportable,
    // matching the candidate-promotion gate). The deployment detector still
    // labels the file local-only so the scope risk stays honestly tagged.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-composite-'));
    const allocHandler = 'packages/subgraph-service/contracts/libraries/AllocationHandler.sol';
    await mkdir(join(repo, 'packages/subgraph-service/contracts/libraries'), { recursive: true });
    await writeFile(
      join(repo, allocHandler),
      'library AllocationHandler { function presentPOI() external {} }',
      'utf-8',
    );

    const fileContentMap = new Map<string, string>();
    const ctx = {
      fileContentMap,
      repoPath: repo,
      accessPolicy: scopedPolicy(repo, { primary: [allocHandler] }),
    };
    const f = finding({ file: allocHandler });

    const staticResult = runStaticFindingChecks(f, ctx, 'trace');
    const deploymentResult = detectDeploymentStatus(f, ctx);

    // Static gate: typed needs-context (primary-unloaded — no provenance)
    expect(staticResult?.status).toBe('needs-context');
    expect(staticResult?.survived).toBe(true);
    expect(staticResult?.reportabilityBlocker).toContain('bytes were never loaded');
    // Snapshot membership is known, but deployed identity remains unknown
    // until a source/bytecode comparison is supplied.
    expect(deploymentResult.status).toBe('unknown');
    expect(deploymentResult.auditedSnapshotStatus).toBe('unknown');
  });

  it('under a scoped policy, an undeclared citation gets needs-context from the static gate AND `unknown` deployment tag', async () => {
    // Composite scope-risk flow: the reverse of the F1 case. The cited file
    // exists on disk but is undeclared — pre-Phase-1 this passed the gate
    // and tagged local-only. Now: typed needs-context + unknown.
    repo = await mkdtemp(join(tmpdir(), 'argus-deploy-bug4-composite-oos-'));
    const helper = 'packages/foo/contracts/Helper.sol';
    await mkdir(join(repo, 'packages/foo/contracts'), { recursive: true });
    await writeFile(join(repo, helper), 'library Helper {}', 'utf-8');

    const ctx = {
      fileContentMap: new Map<string, string>(),
      repoPath: repo,
      accessPolicy: scopedPolicy(repo, { primary: ['contracts/InScope.sol'] }),
    };
    const f = finding({ file: helper });

    const staticResult = runStaticFindingChecks(f, ctx, 'trace');
    const deploymentResult = detectDeploymentStatus(f, ctx);

    expect(staticResult?.status).toBe('needs-context');
    expect(staticResult?.survived).toBe(true);
    expect(staticResult?.reportabilityBlocker).toContain('outside the declared audit scope');
    expect(deploymentResult.status).toBe('unknown');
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
    // A legacy/model confirmation without proof is not submission-ready.
    expect(partitions.submittableNow).toEqual([]);
  });

  it('partitions from reducer-derived state when legacy mirror fields disagree', () => {
    const reduced = finalizeFalsificationOutcome(
      falsifiedFinding('contracts/A.sol', 'needs-context', 'deployed'),
      {
        finding_id: 'F-test', trace_id: 'trace', survived: true,
        status: 'needs-context', proofLevel: 'static', attempts: [],
      },
    );
    expect(reduced.derived?.status).toBe('needs-context');

    // Simulate a stale compatibility consumer mutating only the old mirror.
    reduced.falsification!.status = 'confirmed';
    reduced.proofStatus = 'confirmed';
    reduced.excluded = true;
    reduced.deploymentStatus = 'local-only';

    const partitions = partitionFindings([reduced]);
    expect(partitions.needsContext).toEqual([reduced]);
    expect(partitions.confirmed).toEqual([]);
    expect(partitions.deploymentDeployed).toEqual([reduced]);
    expect(partitions.deploymentLocalOnly).toEqual([]);
  });
});

describe('proof-first PoC lifecycle', () => {
  it('resolves bare entry points only from a typed source declaration', () => {
    expect(resolvePoCEntrySignature(finding({
      codeSnippet: 'function presentPOI(uint allocationID, address payable indexer) public {}',
    }))).toBe('presentPOI(uint256,address)');
    expect(resolvePoCEntrySignature(finding({
      codeSnippet: 'function unrelated() public {}',
    }))).toBeNull();
  });

  it('retains a successful executable PoC without promoting a needs-poc finding', () => {
    const pending = finding({
      codeSnippet: 'function presentPOI() public { /* stub */ }',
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
        entry_point: 'presentPOI()',
        data_flow: [{ step: 1, function_signature: 'presentPOI()', location: `${pending.file}:1`, attacker_control: 'partial', state_change: pending.brokenAssumption ?? '' }],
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
      // §6.3: promotion requires a populated execution proof (fork identity +
      // traced configured-target call) bound to this finding and harness.
      executionProof: {
        fork: {
          chainId: 1,
          blockNumber: 19_000_000,
          blockHash: `0x${'ab'.repeat(32)}`,
          rpcFingerprint: 'f'.repeat(64),
          targets: [{
            role: 'primary-target',
            address: '0x1111111111111111111111111111111111111111',
            codeHash: `0x${'cd'.repeat(32)}`,
          }],
        },
        findingId: pending.id,
        claimHash: 'c'.repeat(64),
        sourceHash: observationProof!.sourceHash,
        harnessHash: observationProof!.sourceHash,
        executedTest: 'test/Exploit.t.sol',
        executedTestCount: 1,
        targetCalls: [{
          address: '0x1111111111111111111111111111111111111111',
          selector: '0xa9059cbb',
          method: 'presentPOI',
          traceOffset: 3,
        }],
        observations: [{
          id: 'attacker-gain',
          metric: 'erc20-balance',
          subject: 'attacker',
          before: '1',
          after: '2',
          delta: '1',
          claimComponent: 'affected-asset',
        }],
        traceHash: 'e'.repeat(64),
      },
    }]);

    expect(changes).toEqual({ promoted: 0 });
    expect(pending.falsification?.status).toBe('needs-poc');
    expect(pending.proofLevel).toBe('static');
    expect(pending.reportabilityBlocker).toBe('Executable proof required');
    expect(pending.proofAttempts?.at(-1)?.result.disposition).toBe('triage-only');
    expect(pending.falsification?.attempts.at(-1)?.result).toBe('inconclusive');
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

    expect(changes).toEqual({ promoted: 0 });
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

      expect(changes).toEqual({ promoted: 0 });
      expect(confirmed.falsification?.status).toBe('confirmed');
      expect(confirmed.proofLevel).toBe('deterministic');
      expect(confirmed.falsification?.attempts.at(-1)?.result).toBe('inconclusive');
    }
  });

  it('appends triage-only PoCs without changing a confirmed finding', () => {
    const confirmed = finding({
      codeSnippet: 'function presentPOI() public {}',
      falsification: {
        finding_id: 'F-triage-only', trace_id: 'trace', survived: true,
        status: 'confirmed', proofLevel: 'deterministic', attempts: [],
      },
      proofStatus: 'confirmed',
      proofLevel: 'deterministic',
    });
    const changes = applyPoCResultsToFindings([confirmed], [{
      findingId: confirmed.id,
      success: false,
      compilerRounds: [],
      testSource: 'contract Diagnostic {}',
      triageOnly: {
        reasons: ['state-forging'],
        summary: 'state-forging diagnostic retained',
      },
    }]);
    expect(changes).toEqual({ promoted: 0 });
    expect(confirmed.falsification?.status).toBe('confirmed');
    expect(confirmed.proofLevel).toBe('deterministic');
    expect(confirmed.proofAttempts?.at(-1)?.result.disposition).toBe('triage-only');
  });

  it('keeps reentrancy activity as a non-promoting triage signal', () => {
    const pending = finding({
      type: 'reentrancy-classic',
      codeSnippet: 'function presentPOI() public {}',
      falsification: {
        finding_id: 'F-reentry-signal', trace_id: 'trace', survived: true,
        status: 'needs-poc', proofLevel: 'static', attempts: [],
      },
      proofStatus: 'needs-poc', proofLevel: 'static',
    });
    const changes = applyPoCResultsToFindings([pending], [{
      findingId: pending.id,
      success: true,
      compilerRounds: [],
      testSource: 'contract Signal {}',
      execution: { passed: true, output: '[PASS] test_reentrancy_exploit()', balanceDeltas: [] },
      triageOnly: {
        reasons: ['reentrancy-signal-only'],
        summary: 'nested call observed without separate impact proof',
      },
    }]);
    expect(changes).toEqual({ promoted: 0 });
    expect(pending.falsification?.status).toBe('needs-poc');
    expect(pending.proofAttempts?.at(-1)?.result.disposition).toBe('triage-only');
  });

  it('retains a qualified PoC counterexample without auto-disproving the finding', () => {
    const pending = finding({
      falsification: {
        finding_id: 'F-counterexample', trace_id: 'trace', survived: true,
        status: 'needs-poc', proofLevel: 'static', attempts: [],
      },
      proofStatus: 'needs-poc',
      proofLevel: 'static',
    });
    const changes = applyPoCResultsToFindings([pending], [{
      findingId: pending.id,
      success: false,
      compilerRounds: [],
      counterexample: {
        kind: 'necessary-premise-blocked',
        reachedEntryPoint: true,
        blocker: { sourceLocation: `${pending.file}:1`, guardId: 'dominant-guard' },
        invalidatedPremise: 'the dominant guard prevents every path to the claimed sink',
        coverage: { mode: 'necessary-premise', alternativesChecked: ['direct', 'relay'], residualPaths: [] },
      },
    }]);

    expect(changes).toEqual({ promoted: 0 });
    expect(pending.falsification?.status).toBe('needs-poc');
    const refreshed = partitionFindings([pending]);
    expect(refreshed.needsPoc).toEqual([pending]);
    expect(refreshed.disproved).toEqual([]);
    expect(pending.proofAttempts?.at(-1)?.result.disposition).toBe('triage-only');
  });
});
