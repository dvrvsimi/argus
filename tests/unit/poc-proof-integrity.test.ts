import { chmod, mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  compileTest,
  canonicalPoCFunctionSignature,
  editableHarnessIntegrityFlags,
  executeTest,
  forgeBuildArgs,
  forgeTestArgs,
  findClaimBoundPoCObservation,
  generatedSourceSafetyError,
  hasExecutablePoCProofStructure,
  hasExplicitPoCAssertion,
  hasPoCTargetInteraction,
  markPoCForReview,
  parseForgeTestOutcome,
  validatePoCConfig,
  type PoCFinding,
} from '../../src/poc/poc-generator.js';
import { FORK_RPC_ALIAS, genericTemplate, reentrancyTemplate } from '../../src/poc/templates.js';
import { sanitizedTargetEnv } from '../../src/utils/child-env.js';
import { SecretValue } from '../../src/utils/secrets.js';

// TemplateParams no longer carries rpcUrl (review C1): the fork endpoint is
// always the foundry.toml env alias, never generated source.
const params = {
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

const tmpDirs: string[] = [];

afterEach(async () => {
  for (const dir of tmpDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

/** A fake `forge` executable emitting `script` for any invocation. */
async function fakeForge(script: string): Promise<{ forgePath: string; workDir: string }> {
  const dir = await mkdtemp(join(tmpdir(), 'argus-poc-test-'));
  tmpDirs.push(dir);
  const forgePath = join(dir, 'forge');
  await writeFile(forgePath, `#!/usr/bin/env bash\n${script}\n`, 'utf-8');
  await chmod(forgePath, 0o755);
  return { forgePath, workDir: dir };
}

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

  it('never fabricates zero-argument ABI calls from bare names', () => {
    expect(canonicalPoCFunctionSignature('Vault.withdraw')).toBeNull();
    expect(canonicalPoCFunctionSignature('withdraw(uint amount, address payable recipient)'))
      .toBe('withdraw(uint256,address)');
    expect(canonicalPoCFunctionSignature('withdraw()')).toBe('withdraw()');
    expect(canonicalPoCFunctionSignature('withdraw(bytes calldata payload)')).toBeNull();
  });

  it('parses only one anchored Foundry pass result', () => {
    expect(parseForgeTestOutcome('[PASS] test_exploit() (gas: 1)').isSingleStructuredPass).toBe(true);
    expect(parseForgeTestOutcome('console: [PASS] test_exploit()').isSingleStructuredPass).toBe(false);
    expect(parseForgeTestOutcome('[PASS] test_exploit()\n[PASS] test_other()').isSingleStructuredPass).toBe(false);
    expect(parseForgeTestOutcome('[SKIP] test_exploit()').isSingleStructuredPass).toBe(false);
  });

  it('tags editable code that can bypass or counterfeit the immutable wrapper', () => {
    const terminating = genericTemplate(params).replace(
      '// YOUR EXPLOIT CODE HERE',
      'assembly { stop() }',
    );
    const spoofed = genericTemplate(params).replace(
      '// YOUR EXPLOIT CODE HERE',
      'emit log("argus_wrapper_complete");',
    );
    const ordinaryReturn = genericTemplate(params).replace(
      '// YOUR EXPLOIT CODE HERE',
      'if (block.timestamp == 0) return;',
    );

    expect(editableHarnessIntegrityFlags(terminating)).toContain('terminating-assembly');
    expect(editableHarnessIntegrityFlags(spoofed)).toContain('reserved-observation-marker');
    expect(editableHarnessIntegrityFlags(ordinaryReturn)).toEqual([]);
  });

  it('marks every PoC lifecycle result as a hash-bound human-review artifact', () => {
    const source = genericTemplate(params);
    const reviewed = markPoCForReview({
      findingId: finding.id,
      success: true,
      testSource: source,
      compilerRounds: [{ round: 1, success: true, errors: [] }],
    });

    expect(reviewed.triageOnly).toMatchObject({
      reviewRequired: true,
      quality: 'compiled',
      reasons: ['human-review-required'],
    });
    expect(reviewed.triageOnly?.sourceHash).toMatch(/^[0-9a-f]{64}$/);
    expect(reviewed.triageOnly?.harnessHash).toMatch(/^[0-9a-f]{64}$/);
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

    expect(forgeBuildArgs(workDir)).toEqual(['build', '--root', workDir]);
    expect(forgeBuildArgs(workDir, true)).toEqual(['build', '--via-ir', '--root', workDir]);
  });

  it('never puts the RPC URL in forge argv (review H1; deliberate change)', () => {
    // Deliberate change from the Phase-3 form: `--fork-url <raw-url>` exposed
    // the credential to every same-UID process via `ps`. The fork endpoint now
    // reaches forge only through the env channel (RPC_URL + foundry.toml
    // alias); argv carries the fork block number only. Roadmap §6.1 (PR 6)
    // will rebuild fork-arg handling; the env alias satisfies its intent.
    const workDir = '/tmp/audit repo"; touch /tmp/should-not-run';
    const args = forgeTestArgs(workDir, 'test/Exploit.t.sol', 19_000_000);

    expect(args).toEqual([
      'test',
      '--root',
      workDir,
      '--match-path',
      'test/Exploit.t.sol',
      '-vvvv',
      '--fork-block-number',
      '19000000',
    ]);
    expect(args).not.toContain('--fork-url');
    expect(args.join(' ')).not.toMatch(/https?:\/\//);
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

describe('generated source credential containment (review C1)', () => {
  it('templates fork via the env alias and never embed a raw URL', () => {
    for (const source of [genericTemplate(params), reentrancyTemplate(params)]) {
      expect(source).toContain(`vm.createSelectFork("${FORK_RPC_ALIAS}", 1)`);
      expect(source).not.toMatch(/https?:\/\//);
      expect(source).not.toContain('wss://');
    }
  });

  it('records a callback only after the editable reentrant action returns', () => {
    const source = reentrancyTemplate(params);
    const receiveBody = source.slice(source.indexOf('receive() external payable {'), source.indexOf('fallback() external payable {'));
    expect(receiveBody.indexOf('// ==== ARGUS EDITABLE SECTION 1 END ====')).toBeLessThan(
      receiveBody.indexOf('reentryCount++;'),
    );
  });

  it('asserts the raw RPC URL out of generated source before persisting', () => {
    const rpcUrl = new SecretValue('https://mainnet.example/v2/supersecretkey');
    expect(generatedSourceSafetyError('contract T {} // https://mainnet.example/v2/supersecretkey', rpcUrl))
      .toContain('raw RPC URL');
    expect(generatedSourceSafetyError(genericTemplate(params), rpcUrl)).toBeNull();
  });

  it('rejects URL-shaped strings from model output even when they are not the configured URL', () => {
    const rpcUrl = new SecretValue('https://mainnet.example/v2/supersecretkey');
    const withUrl = `${genericTemplate(params)}\n// see https://attacker.invalid/exfil\n`;
    expect(generatedSourceSafetyError(withUrl, rpcUrl)).toContain('URL-shaped');
    expect(generatedSourceSafetyError(genericTemplate(params), rpcUrl)).toBeNull();
  });

  it('redacts the RPC URL from compile diagnostics (review C2)', async () => {
    const secret = 'https://mainnet.example/v2/supersecretkey';
    const { forgePath, workDir } = await fakeForge(
      `echo "Error: fork failed for ${secret}" >&2\nexit 1`,
    );
    const result = await compileTest(
      workDir, 'test/Exploit.t.sol', 10_000, forgePath,
      sanitizedTargetEnv({}, { PATH: process.env.PATH }),
      [new SecretValue(secret)],
    );
    expect(result.success).toBe(false);
    expect(result.errors.join('\n')).toContain('[redacted]');
    expect(result.errors.join('\n')).not.toContain('supersecretkey');
  });

  it('redacts the RPC URL from execution output (review C2)', async () => {
    const secret = 'https://mainnet.example/v2/supersecretkey';
    const { forgePath, workDir } = await fakeForge(
      `echo "forking ${secret}"\necho "[PASS] test_exploit()"`,
    );
    const result = await executeTest(
      workDir, 'test/Exploit.t.sol', new SecretValue(secret), 19_000_000, 10_000, forgePath,
      sanitizedTargetEnv({}, { PATH: process.env.PATH }),
    );
    expect(result.passed).toBe(true);
    expect(result.output).toContain('[redacted]');
    expect(result.output).not.toContain('supersecretkey');
  });
});
