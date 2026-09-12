import { describe, expect, it } from 'vitest';
import type { CallGraph } from '../../src/context/deterministic.js';
import type { AuditContext, FindingV2 } from '../../src/types/index.js';
import {
  canAutoDisproveNotABug,
  isProofBackedInvariantFailure,
  matchesNotABug,
  proseNotABugRequiresSourceBackedReview,
} from '../../src/verify/falsifier.js';
import { selectRelevantInvariantProbeResults } from '../../src/verify/falsifier.js';
import { classifyProbeFailure, runRepositoryExecutionProbe } from '../../src/verify/execution.js';
import { runStaticFindingChecks } from '../../src/verify/static-checks.js';
import { analyzeTaintTrace } from '../../src/verify/taint.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { selectEvidencePaths } from '../../src/orchestrator-v2.js';
import { deduplicateFindings, deduplicatePriorFindings, selectRelevantEvidenceFiles, variantAwareFindingKey } from '../../src/agents/coordinator.js';

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-001',
    type: 'access-control-missing',
    severity: 'high',
    confidence: 0.8,
    chain: 'evm',
    file: 'Vault.sol',
    lines: [1, 5],
    function: 'withdraw',
    codeSnippet: 'function withdraw(uint amount) public { balances[msg.sender] -= amount; token.transfer(msg.sender, amount); }',
    description: 'Attacker-controlled caller reaches token transfer after mutating balances.',
    brokenAssumption: 'withdraw() must preserve balances before token.transfer() sends assets.',
    exploitScenario: ['Attacker calls withdraw(100)', 'Vault sends 100 tokens to attacker'],
    validated: false,
    excluded: false,
    recommendation: 'Require valid accounting and access checks before transfer.',
    references: [],
    trace_id: 'trace',
    audit_id: 'audit',
    perspective: 'test',
    hunterExploitPath: {
      entryPoint: 'Vault.sol:1:Vault.withdraw',
      sinkOperation: 'token.transfer',
      attackerControlAtSink: 'partial',
    },
    ...overrides,
  };
}

describe('verification gates', () => {
  it('fails findings that reference files outside the loaded audit scope', () => {
    const result = runStaticFindingChecks(
      finding({ file: 'Missing.sol' }),
      { fileContentMap: new Map([['Vault.sol', 'contract Vault {}']]) },
      'trace',
    );

    expect(result?.status).toBe('needs-context');
    expect(result?.attempts[0].evidence).toContain('not materialized');
  });

  it('fails source ranges whose end exceeds the sealed file or uses fractional lines', () => {
    const content = `${finding().codeSnippet}\nsecond line`;
    const outsideEnd = runStaticFindingChecks(
      finding({ lines: [1, 3] }),
      { fileContentMap: new Map([['Vault.sol', content]]) },
      'trace',
    );
    const fractional = runStaticFindingChecks(
      finding({ lines: [1, 1.5] }),
      { fileContentMap: new Map([['Vault.sol', content]]) },
      'trace',
    );

    expect(outsideEnd?.attempts[0].evidence).toContain('end line 3 is outside');
    expect(fractional?.attempts[0].evidence).toContain('must use integer line numbers');
  });

  it('fails medium+ findings without concrete exploit path or scenario', () => {
    const result = runStaticFindingChecks(
      finding({ hunterExploitPath: undefined, exploitScenario: [] }),
      { fileContentMap: new Map([['Vault.sol', finding().codeSnippet]]) },
      'trace',
    );

    expect(result?.status).toBe('gate-rejected');
    expect(result?.attempts[0].evidence).toContain('lacks exploit path');
  });

  it('accepts concrete permissionless reachability phrased as any address', () => {
    const concrete = finding({
      description: 'Any address can call withdraw and reach the token transfer.',
      brokenAssumption: 'The caller must have a recorded balance before assets are transferred.',
    });
    const result = runStaticFindingChecks(
      concrete,
      { fileContentMap: new Map([['Vault.sol', `${concrete.codeSnippet}\n\n\n\n`]]) },
      'trace',
    );

    expect(result).toBeNull();
  });

  it('relocates the cited line range when the provenance-backed snippet matches elsewhere in the sealed file', () => {
    const snippet = finding().codeSnippet;
    const content = ['contract Vault {', 'function unrelated() external {}', '}', snippet, ''].join('\n');
    const provenance = { path: 'Vault.sol', corpusRole: 'primary' as const,
      contentHash: 'a'.repeat(64), scopeSource: 'synthetic-scope' };
    const warnings: string[] = [];
    const subject = finding({ lines: [1, 3], provenance });
    const result = runStaticFindingChecks(
      subject,
      { fileContentMap: new Map([['Vault.sol', content]]) },
      'trace',
      warnings,
    );
    expect(result).toBeNull();
    expect(subject.lines).toEqual([4, 4]);
    expect(warnings.some(warning =>
      warning.includes('cited line range 1-3 does not contain the quoted snippet') &&
      warning.includes('relocated to the actual sealed span 4-4'))).toBe(true);
  });

  it('still gate-rejects a provenance-backed snippet absent from the sealed file entirely', () => {
    const provenance = { path: 'Vault.sol', corpusRole: 'primary' as const,
      contentHash: 'a'.repeat(64), scopeSource: 'synthetic-scope' };
    const result = runStaticFindingChecks(
      finding({ lines: [1, 3], provenance }),
      { fileContentMap: new Map([['Vault.sol', ['contract Vault {', 'function unrelated() external {}', '}'].join('\n')]]) },
      'trace',
    );
    expect(result?.status).toBe('gate-rejected');
    expect(result?.reportabilityBlocker).toContain('sealed source range');
  });

  it('warns instead of rejecting an ordered abbreviated quotation from the sealed range', () => {
    const content = `function withdraw(uint amount) public {
      uint beforeBalance = balances[msg.sender];
      balances[msg.sender] -= amount;
      emit Withdrawal(msg.sender, amount);
      token.transfer(msg.sender, amount);
    }`;
    const provenance = { path: 'Vault.sol', corpusRole: 'primary' as const,
      contentHash: 'a'.repeat(64), scopeSource: 'synthetic-scope' };
    const warnings: string[] = [];
    const result = runStaticFindingChecks(
      finding({ lines: [1, 6], provenance, codeSnippet: `function withdraw(uint amount) public {
        ...
        balances[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
      }` }),
      { fileContentMap: new Map([['Vault.sol', content]]) },
      'trace',
      warnings,
    );
    expect(result).toBeNull();
    expect(warnings).toContain('code snippet is an ordered abbreviated quotation; falsification must review the full sealed source range');
  });

  it('emits deterministic taint/value-flow path-hint evidence from call graph data', () => {
    const graph: CallGraph = {
      functions: [{
        name: 'withdraw',
        file: 'Vault.sol',
        startLine: 1,
        endLine: 5,
        containingType: 'Vault',
        visibility: 'public',
        params: ['amount'],
      }],
      edges: [{
        caller: { file: 'Vault.sol', function: 'withdraw', line: 3 },
        callee: 'token.transfer',
        type: 'external',
        args: ['msg.sender', 'amount'],
      }],
      stateAccesses: [{
        file: 'Vault.sol',
        function: 'withdraw',
        line: 2,
        state: 'balances',
        accessType: 'write',
      }],
      guards: [],
    };

    const result = analyzeTaintTrace(finding(), graph);

    expect(result?.attempt.result).toBe('path-hint');
    expect(result?.attempt.evidence).toContain('sink_matched=true');
    expect(result?.summary.stateTouched).toContain('balances:write');
  });

  it('does not disprove findings solely because deterministic graph evidence is incomplete', () => {
    const graph: CallGraph = {
      functions: [],
      edges: [],
      stateAccesses: [],
      guards: [],
    };

    const result = analyzeTaintTrace(finding(), graph);

    expect(result?.attempt.result).toBe('inconclusive');
    expect(result?.attempt.evidence).toContain('entry_matched=false');
  });

  it('matches long protocol not-a-bug rules against concise hunter wording', () => {
    const rule = "Permissionless dust deposits can make a caller's supplied account snapshot stale and revert their transaction; the protocol lists this as an accepted retriable griefing tradeoff, not a rewardable bug by itself.";
    const result = matchesNotABug(
      finding({
        description: 'Any address can send a dust deposit to an account and make the owner supplied account snapshot stale.',
        brokenAssumption: 'Permissionless deposits should not cause retriable stale account griefing.',
        exploitScenario: ['Attacker calls deposit with dust before the owner transaction, causing stale-state rejection.'],
      }),
      [rule],
    );

    expect(result).toBe(rule);
  });

  it('does not match unrelated findings to protocol not-a-bug rules', () => {
    const result = matchesNotABug(
      finding({
        description: 'Untrusted caller bypasses proxy onlyOwner and upgrades the module implementation.',
        brokenAssumption: 'Module upgrades must be owner-gated through the proxy.',
      }),
      ['Permissionless dust deposits can make a caller supplied account snapshot stale and revert their transaction.'],
    );

    expect(result).toBeNull();
  });

  it('does not auto-disprove material-impact findings with transition-only not-a-bug rules', () => {
    const result = matchesNotABug(
      finding({
        type: 'oracle-staleness',
        file: 'contracts/modules/PositionMigration.sol',
        function: 'migratePosition',
        description: 'A legacy position can migrate using a stale cached oracle value and withdraw value before a fresh root creates under-backed accounting.',
        brokenAssumption: 'Migration should require fresh oracle proof before value can be extracted.',
        exploitScenario: [
          'Owner migrates with collateral sized to stale units.',
          'Owner withdraws before refreshPosition applies the latest root, leaving a deficit.',
        ],
      }),
      [
        'Legacy positions are intentionally restricted after v2: registration, deposit, withdraw, and reactivate are blocked while exit, liquidate, migratePosition, and refreshPosition remain allowed.',
      ],
    );

    expect(result).toBeNull();
  });

  it('only auto-disproves low/info exact not-a-bug matches without material impact', () => {
    const rule = 'Dust deposits below the minimum share threshold are accepted design noise.';

    expect(canAutoDisproveNotABug(
      finding({
        severity: 'low',
        description: rule,
        brokenAssumption: '',
        codeSnippet: '',
        exploitScenario: [],
      }),
      rule,
    )).toBe(true);

    expect(canAutoDisproveNotABug(
      finding({
        severity: 'medium',
        description: rule,
        brokenAssumption: '',
        exploitScenario: [],
      }),
      rule,
    )).toBe(false);

    expect(canAutoDisproveNotABug(
      finding({
        severity: 'low',
        description: `${rule} The attacker can drain user funds.`,
        brokenAssumption: '',
        exploitScenario: ['Attacker drains user funds.'],
      }),
      rule,
    )).toBe(false);
  });

  it('routes material prose not-a-bug matches through source-backed falsification', () => {
    const rule = 'Authorized operators may update validator configuration by design.';
    expect(proseNotABugRequiresSourceBackedReview(
      finding({
        severity: 'medium',
        description: 'An unprivileged caller can bypass the operator check and corrupt validator voting power.',
        exploitScenario: ['Caller bypasses the role check.', 'Validator voting power is corrupted.'],
      }),
      rule,
    )).toBe(true);
    const lowRule = 'Dust deposits below the minimum share threshold are accepted design noise.';
    expect(proseNotABugRequiresSourceBackedReview(
      finding({
        severity: 'low',
        description: lowRule,
        brokenAssumption: '',
        codeSnippet: '',
        exploitScenario: [],
        hunterExploitPath: undefined,
      }),
      lowRule,
    )).toBe(false);
  });

  it('only attaches invariant probe results that map to the finding target', () => {
    const targets: InvariantTarget[] = [
      {
        id: 'target-asset-conservation',
        source: 'protocol',
        property: 'Vault token balance must cover user liabilities.',
        type: 'vault',
        critical: true,
        components: ['Vault'],
        assets: ['token'],
        accountingVariables: ['totalLiabilities'],
        entrypoints: ['Vault.sol:withdraw'],
        expectedProbeType: 'invariant',
        breakSignals: ['accounting-drift'],
      },
      {
        id: 'target-governance-auth',
        source: 'recon',
        property: 'Governance upgrades must require owner authorization.',
        type: 'governance',
        critical: true,
        components: ['Proxy'],
        assets: [],
        accountingVariables: [],
        entrypoints: ['Proxy.sol:upgradeTo'],
        expectedProbeType: 'unit',
        breakSignals: ['auth-bypass'],
      },
    ];

    const probe = (targetId: string, status: InvariantExecutionProbeResult['status']): InvariantExecutionProbeResult => ({
      name: `probe-${targetId}`,
      reason: 'unit test fixture',
      targetIds: [targetId],
      plan: {
        id: `plan-${targetId}`,
        kind: 'existing-test',
        runner: 'foundry',
        command: ['forge', 'test'],
        targetIds: [targetId],
        confidence: 0.8,
        reason: 'unit test fixture',
        source: 'existing-tests',
        executable: true,
        artifactKind: 'executable-test',
        binding: {
          targetIds: [], targetFiles: [], claimIds: [], findingIds: [],
          expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
        },
      },
      tool: 'forge',
      command: ['forge', 'test'],
      status,
      durationMs: 1,
      stdout: '',
      stderr: '',
      verification: {
        proofCapable: false, identityVerified: false, observedTests: [], observedAssertions: [],
        verdict: 'diagnostic', reason: 'existing tests are diagnostic by default',
      },
    });

    const relevant = selectRelevantInvariantProbeResults(
      finding({ invariantTargetId: 'target-governance-auth' }),
      [
        probe('target-asset-conservation', 'failed'),
        probe('target-governance-auth', 'passed'),
      ],
      targets,
    );

    expect(relevant.map((item) => item.targetIds[0])).toEqual(['target-governance-auth']);
  });

  it('does not treat generic command failures as invariant proof', () => {
    const probe: InvariantExecutionProbeResult = {
      name: 'probe-compile-error',
      reason: 'unit test fixture',
      targetIds: ['target-asset-conservation'],
      plan: {
        id: 'plan-compile-error',
        kind: 'existing-test',
        runner: 'foundry',
        command: ['forge', 'test'],
        targetIds: ['target-asset-conservation'],
        confidence: 0.8,
        reason: 'existing invariant-like test',
        source: 'existing-tests',
        executable: true,
        artifactKind: 'executable-test',
        binding: {
          targetIds: [], targetFiles: [], claimIds: [], findingIds: [],
          expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
        },
      },
      tool: 'forge',
      command: ['forge', 'test'],
      status: 'failed',
      durationMs: 1,
      stdout: '',
      stderr: 'Error: Compiler run failed: cannot find module',
      verification: {
        proofCapable: false, identityVerified: false, observedTests: [], observedAssertions: [],
        verdict: 'diagnostic', reason: 'compile failure',
      },
    };

    expect(isProofBackedInvariantFailure(probe)).toBe(false);
    expect(classifyProbeFailure(probe)).toBe('dependency-error');
    expect(isProofBackedInvariantFailure({
      ...probe,
      name: 'probe-assertion',
      failureKind: 'proof-failure',
      stderr: 'Invariant violation: total assets must cover liabilities\nCounterexample found',
      verification: {
        proofCapable: true,
        identityVerified: true,
        observedTests: ['test_asset_conservation'],
        observedAssertions: ['ARGUS_ASSERT_SOLVENCY'],
        verdict: 'claim-supported',
        reason: 'explicit test/assertion binding matched',
      },
    })).toBe(true);
    expect(classifyProbeFailure({
      status: 'failed',
      stdout: '',
      stderr: 'Invariant violation: total assets must cover liabilities\nCounterexample found',
    })).toBe('proof-failure');
  });

  it('refuses repository probes without a broker-bound sandbox harness', async () => {
    const result = await runRepositoryExecutionProbe('/synthetic/repo', 'evm', 'foundry', true);

    expect(result.status).toBe('skipped');
    expect(result.failureKind).toBe('none');
    expect(result.command).toEqual([]);
    expect(result.reason).toContain('sandbox backend unavailable');
  });

  it('ranks deployment/config evidence ahead of generic docs and unrelated json', () => {
    const selected = selectEvidencePaths(
      [
        'docs/overview.md',
        'misc/random.json',
        'deployments/mainnet/Vault.addresses.json',
        'hardhat.config.ts',
        'test/Vault.withdraw.test.ts',
      ],
      new Set(['contracts/Vault.sol']),
      new Set(),
    );

    expect(selected.slice(0, 3)).toEqual([
      'deployments/mainnet/Vault.addresses.json',
      'hardhat.config.ts',
      'test/Vault.withdraw.test.ts',
    ]);
  });

  it('retrieves evidence relevant to the hunter batch instead of fixed insertion order', () => {
    const context: AuditContext = {
      auditId: 'audit',
      targetDir: '/repo',
      repoPath: '/repo',
      files: [{ path: 'contracts/Vault.sol', content: 'contract Vault {}', chars: 17 }],
      evidenceFiles: [
        { path: 'docs/overview.md', content: 'general overview', chars: 16, evidenceClass: 'docs' as const },
        { path: 'deployments/mainnet/Vault.addresses.json', content: '{"vault":"0x1","oracle":"0x2","proxy":"0x3"}', chars: 43, evidenceClass: 'config' as const },
        { path: 'test/Vault.withdraw.test.ts', content: 'withdraw stale accounting oracle regression', chars: 42, evidenceClass: 'tests' as const },
      ],
      sourceCode: '',
      profile: {} as never,
      protocolMatch: null,
      recon: {
        chain: 'evm',
        framework: 'foundry',
        language: 'solidity',
        programs: [{ name: 'Vault', entryPoints: ['withdraw'] }],
        hunters: ['adversarial'],
      },
      hunterSurfaceIntents: {
        adversarial: {
          targetSurfaces: ['vault oracle withdraw'],
          evidenceFocus: ['config', 'tests'],
          scopePolicy: 'implementation-first',
          rationale: [],
        },
      },
    };

    const selected = selectRelevantEvidenceFiles(
      context,
      'adversarial',
      'function withdraw() external { oracle.latestAnswer(); }',
      2,
    );

    expect(selected.map((file) => file.path)).toEqual([
      'deployments/mainnet/Vault.addresses.json',
      'test/Vault.withdraw.test.ts',
    ]);
  });

  it('uses stable structured variant keys and keeps distinct asset variants separate', () => {
    const usdc = finding({
      id: 'F-USDC',
      rootCauseKey: 'vault::withdraw::accounting',
      description: 'asset: USDC withdraw path uses stale accounting.',
      exploitScenario: ['Withdraw stale USDC accounting'],
    });
    const weth = finding({
      id: 'F-WETH',
      rootCauseKey: 'vault::withdraw::accounting',
      description: 'asset: WETH withdraw path uses stale accounting.',
      exploitScenario: ['Different wording for the same stale accounting path'],
    });
    const duplicateUsdc = finding({
      id: 'F-USDC-DUP',
      rootCauseKey: 'vault::withdraw::accounting',
      description: 'asset: USDC withdrawal has stale accounting with alternate wording.',
      exploitScenario: ['Alternate prose should not make a new key'],
    });

    expect(variantAwareFindingKey(usdc)).toBe(variantAwareFindingKey(duplicateUsdc));
    expect(variantAwareFindingKey(usdc)).not.toBe(variantAwareFindingKey(weth));

    const deduped = deduplicateFindings([usdc, weth, duplicateUsdc]);
    expect(deduped).toHaveLength(2);
    expect(deduped.flatMap((item) => item.mergedFindingIds ?? [])).toContain('F-USDC-DUP');
  });

  it('preserves distinct mechanisms at the same function and overlapping lines', () => {
    const accounting = finding({ id: 'F-ACCOUNT', type: 'oracle-staleness', rootCauseKey: 'accounting-root', lines: [10, 14] });
    const authorization = finding({ id: 'F-AUTH', type: 'access-control-missing', rootCauseKey: 'authorization-root', lines: [11, 15] });
    expect(deduplicateFindings([accounting, authorization]).map((item) => item.id)).toEqual(['F-ACCOUNT', 'F-AUTH']);
  });

  it('preserves distinct prior-round mechanisms while merging identical identities', () => {
    const base = { severity: 'high', file: 'Vault.sol', function: 'withdraw' };
    const result = deduplicatePriorFindings([
      { ...base, id: 'A', type: 'accounting', description: 'stale debt accounting', identityKey: 'root-a' },
      { ...base, id: 'B', type: 'authorization', description: 'missing caller authorization', identityKey: 'root-b' },
      { ...base, id: 'A2', type: 'accounting', description: 'longer stale debt accounting evidence', identityKey: 'root-a' },
    ]);
    expect(result).toHaveLength(2);
    expect(result.find((item) => item.identityKey === 'root-a')?.corroborationCount).toBe(2);
  });
});
