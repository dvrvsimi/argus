import { describe, expect, it } from 'vitest';

import {
  forgeBuildArgs,
  forgeTestArgs,
  findClaimBoundPoCObservation,
  hasExecutablePoCProofStructure,
  hasExplicitPoCAssertion,
  hasPoCTargetInteraction,
  validatePoCConfig,
  type PoCFinding,
} from '../../src/poc/poc-generator.js';
import { genericTemplate } from '../../src/poc/templates.js';

const params = {
  rpcUrl: 'https://rpc.example',
  blockNumber: 1,
  chainId: 1,
  contracts: [],
  tokens: [],
  entryPoint: 'withdraw(uint256)',
  sinkOperation: 'asset transfer',
  exploitPathSummary: 'withdraw reaches an unauthorized transfer',
  economicContext: 'victim principal is lost',
  vulnType: 'access-control',
};

const finding: PoCFinding = {
  id: 'F-observation',
  type: 'access-control',
  severity: 'high',
  location: { file: 'src/Vault.sol', function: 'withdraw' },
  evidence: {},
  brokenAssumption: 'An unauthorized caller can withdraw victim assets',
  exploit_path: {
    entry_point: 'withdraw(uint256)',
    data_flow: [{
      step: 1,
      function_signature: 'withdraw(uint256)',
      location: 'src/Vault.sol:10',
      attacker_control: 'full',
      state_change: 'transfers assets to the unauthorized caller',
    }],
    sink_reached: true,
    sink_operation: 'asset transfer',
    attacker_control_at_sink: 'full',
    path_broken_at: null,
    economic_model: null,
  },
};

describe('PoC proof integrity', () => {
  it('rejects the untouched generic template as vacuous', () => {
    expect(hasExplicitPoCAssertion(genericTemplate(params))).toBe(false);
  });

  it('accepts an explicit forge-std assertion inside the exploit test', () => {
    const source = genericTemplate(params).replace(
      '// YOUR EXPLOIT ASSERTION HERE',
      'if (stolenAmount > 0) { stolenAmount += 1; }\n        assertGt(stolenAmount, 0, "no value extracted");',
    );
    expect(hasExplicitPoCAssertion(source)).toBe(true);
  });

  it('ignores assertions in comments, strings, and non-test helpers', () => {
    const source = genericTemplate(params)
      .replace('// YOUR EXPLOIT ASSERTION HERE', '// assertGt(fake, 0); string memory x = "assert(true)";')
      + '\nfunction helper() pure { assert(true); }\n';
    expect(hasExplicitPoCAssertion(source)).toBe(false);
  });

  it('rejects obvious tautologies as executable assertions', () => {
    expect(hasExplicitPoCAssertion('contract T { function testExploit() public { assertTrue(true); } }')).toBe(false);
    expect(hasExplicitPoCAssertion('contract T { function testExploit() public { assertEq(amount, amount); } }')).toBe(false);
    expect(hasExplicitPoCAssertion('contract T { function testExploit() public { assertGt(1, 0); } }')).toBe(false);
  });

  it('requires a target interaction in addition to a meaningful assertion', () => {
    const assertionOnly = 'contract T { function testExploit() public { uint256 stolen = 1; assertGt(stolen, 0); } }';
    const interacting = 'contract T { function testExploit() public { vault.withdraw(1); assertGt(stolen, 0); } }';

    expect(hasPoCTargetInteraction(assertionOnly)).toBe(false);
    expect(hasExecutablePoCProofStructure(assertionOnly)).toBe(false);
    expect(hasPoCTargetInteraction(interacting)).toBe(true);
    expect(hasExecutablePoCProofStructure(interacting)).toBe(true);
  });

  it('binds executable proof to an asserted before/after target observation', () => {
    const source = `contract T {
      function testExploit() public {
        uint256 beforeBalance = token.balanceOf(attacker);
        vault.withdraw(1);
        uint256 afterBalance = token.balanceOf(attacker);
        uint256 gained = afterBalance - beforeBalance;
        assertGt(gained, 0);
      }
    }`;

    expect(findClaimBoundPoCObservation(source, finding)).toMatchObject({
      findingId: 'F-observation',
      targetInteraction: 'vault.withdraw(1)',
      observation: 'token.balanceOf(attacker)',
    });
  });

  it('rejects an unrelated local assertion after a claimed target call', () => {
    const source = `contract T {
      function testExploit() public {
        vault.withdraw(1);
        uint256 localResult = 2;
        assertGt(localResult, 0);
      }
    }`;

    expect(hasExecutablePoCProofStructure(source)).toBe(true);
    expect(findClaimBoundPoCObservation(source, finding)).toBeNull();
  });

  it('keeps configurable forge values as literal arguments instead of shell syntax', () => {
    const workDir = '/tmp/audit repo"; touch /tmp/should-not-run';
    const rpcUrl = 'https://rpc.example/$(touch-should-not-run)?key="quoted"';

    expect(forgeBuildArgs(workDir)).toEqual(['build', '--root', workDir]);
    expect(forgeBuildArgs(workDir, true)).toEqual(['build', '--via-ir', '--root', workDir]);
    expect(forgeTestArgs(workDir, 'test/Exploit.t.sol', rpcUrl)).toEqual([
      'test',
      '--root',
      workDir,
      '--match-path',
      'test/Exploit.t.sol',
      '-vvvv',
      '--fork-url',
      rpcUrl,
    ]);
  });

  it('validates fork identity and EVM addresses before invoking Foundry', () => {
    const base = {
      rpcUrl: 'https://rpc.example',
      blockNumber: 0,
      chainId: 1,
      workDir: '/tmp/poc',
      addresses: { VAULT: '0x1111111111111111111111111111111111111111' },
    };
    expect(validatePoCConfig(base)).toBeNull();
    expect(validatePoCConfig({ ...base, blockNumber: 1.5 })).toContain('safe integer');
    expect(validatePoCConfig({ ...base, chainId: 0 })).toContain('positive');
    expect(validatePoCConfig({ ...base, addresses: { VAULT: '0x1234' } })).toContain('20-byte');
    expect(validatePoCConfig({ ...base, workDir: '/' })).toContain('filesystem root');
  });
});
