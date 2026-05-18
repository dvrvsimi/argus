import { describe, expect, it } from 'vitest';
import type { CallGraph } from '../../src/context/deterministic.js';
import type { FindingV2 } from '../../src/types/index.js';
import { matchesNotABug } from '../../src/verify/falsifier.js';
import { selectRelevantInvariantProbeResults } from '../../src/verify/falsifier.js';
import { runStaticFindingChecks } from '../../src/verify/static-checks.js';
import { analyzeTaintTrace } from '../../src/verify/taint.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-001',
    type: 'access-control',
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

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('file not loaded');
  });

  it('fails medium+ findings without concrete exploit path or scenario', () => {
    const result = runStaticFindingChecks(
      finding({ hunterExploitPath: undefined, exploitScenario: [] }),
      { fileContentMap: new Map([['Vault.sol', finding().codeSnippet]]) },
      'trace',
    );

    expect(result?.status).toBe('failed-validation');
    expect(result?.attempts[0].evidence).toContain('lacks exploit path');
  });

  it('emits deterministic taint/value-flow evidence from call graph data', () => {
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

    expect(result?.attempt.result).toBe('confirmed');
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
        type: 'stale-oracle-migration-boundary',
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
        source: 'profile',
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
      },
      tool: 'forge',
      command: ['forge', 'test'],
      status,
      durationMs: 1,
      stdout: '',
      stderr: '',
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
});
