/**
 * Roadmap Phase 6 (§6.1–6.5): fork preflight identity, execution-proof
 * population/requirement, immutable observation harness, strict-change
 * assertion policy, and true counterexamples.
 *
 * No live RPC and no real forge: the JSON-RPC client is injected (§6.2 seam)
 * and forge is a fake executable on a prepended PATH (same pattern as
 * poc-proof-integrity.test.ts).
 */

import { createHash } from 'crypto';
import { chmod, mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  EIP1967_IMPLEMENTATION_SLOT,
  performForkPreflight,
  rpcFingerprintFor,
  type ForkJsonRpcClient,
} from '../../src/poc/fork-identity.js';
import {
  extractEditableSections,
  injectEditableSections,
  observationSpecsForFinding,
  parseRuntimeObservations,
  validateObservationSpecs,
  type ObservationSpec,
} from '../../src/poc/observation-harness.js';
import {
  derivePoCCounterexample,
  findClaimBoundPoCObservation,
  findExecutedTargetCalls,
  generatedSourceSafetyError,
  hasNestedReentrantTargetCall,
  hasStateForgingPoCAction,
  generatePoC,
  pocClaimHash,
  type PoCConfig,
  type PoCFinding,
  type PoCResult,
} from '../../src/poc/poc-generator.js';
import { genericTemplate, type TemplateParams } from '../../src/poc/templates.js';
import {
  appendProofAttempt,
  falsifierAttemptRecord,
  pocAttemptRecord,
  reduceFindingEvidence,
  seedEvidenceFromFalsification,
} from '../../src/verify/evidence-ledger.js';
import { functionSelector, keccak256Hex } from '../../src/utils/keccak.js';
import { SecretValue } from '../../src/utils/secrets.js';
import type { FalsificationResult, FindingV2 } from '../../src/types/index.js';

// ─── Fixtures ───────────────────────────────────────────────────────────────

const VAULT = '0x1111111111111111111111111111111111111111';
const USDC = '0x2222222222222222222222222222222222222222';
const IMPL = '0x3333333333333333333333333333333333333333';
const BLOCK = 291; // 0x123
const BLOCK_HASH = `0x${'ab'.repeat(32)}`;
const ZERO_WORD = `0x${'0'.repeat(64)}`;
const RPC_URL = 'https://rpc.example/v2/supersecretkey';
const CODE = '0x6001600155';

const finding: PoCFinding = {
  id: 'F-fork',
  type: 'access-control',
  severity: 'high',
  location: { file: 'src/Vault.sol', line: 12, function: 'withdraw' },
  evidence: {},
  brokenAssumption: 'An unauthorized caller can withdraw victim token balances',
  exploit_path: {
    entry_point: 'withdraw(uint256)',
    data_flow: [{
      step: 1,
      function_signature: 'withdraw(uint256)',
      location: 'src/Vault.sol:12',
      attacker_control: 'full',
      state_change: 'transfers token balances to the unauthorized caller',
    }],
    sink_reached: true,
    sink_operation: 'asset transfer',
    attacker_control_at_sink: 'full',
    path_broken_at: null,
    economic_model: null,
  },
};

const basePreflightConfig = {
  chainId: 1,
  blockNumber: BLOCK,
  addresses: { vault: VAULT, usdc: USDC },
};

function fakeRpcClient(overrides: {
  chainId?: unknown;
  block?: unknown;
  code?: unknown;
  codeByAddress?: Record<string, unknown>;
  storage?: unknown;
  storageByAddress?: Record<string, unknown>;
} = {}): ForkJsonRpcClient {
  return {
    async call(method, params) {
      const has = (key: keyof typeof overrides) => Object.prototype.hasOwnProperty.call(overrides, key);
      switch (method) {
        case 'eth_chainId':
          return has('chainId') ? overrides.chainId : '0x1';
        case 'eth_getBlockByNumber':
          return has('block') ? overrides.block : { number: '0x123', hash: BLOCK_HASH };
        case 'eth_getCode': {
          const address = String(params[0]).toLowerCase();
          return overrides.codeByAddress?.[address] ?? overrides.code ?? CODE;
        }
        case 'eth_getStorageAt': {
          const address = String(params[0]).toLowerCase();
          return overrides.storageByAddress?.[address] ?? overrides.storage ?? ZERO_WORD;
        }
        default:
          throw new Error(`unexpected method ${method}`);
      }
    },
  };
}

const tmpDirs: string[] = [];
const originalPath = process.env.PATH;

afterEach(async () => {
  process.env.PATH = originalPath;
  for (const dir of tmpDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

/** A fake `forge` executable emitting `script` for any invocation. */
async function fakeForge(script: string): Promise<{ forgePath: string; workDir: string }> {
  const dir = await mkdtemp(join(tmpdir(), 'argus-fork-test-'));
  tmpDirs.push(dir);
  const forgePath = join(dir, 'forge');
  await writeFile(forgePath, `#!/usr/bin/env bash\n${script}\n`, 'utf-8');
  await chmod(forgePath, 0o755);
  process.env.PATH = `${dir}:${originalPath}`;
  const workDir = await mkdtemp(join(tmpdir(), 'argus-fork-work-'));
  tmpDirs.push(workDir);
  return { forgePath, workDir };
}

const PASS_TRACE_SCRIPT = `case "$1" in
  install) exit 1;;
  build) echo "Compiler run successful"; exit 0;;
  test)
    printf '%s\\n' \\
      '[PASS] test_exploit() (gas: 12345)' \\
      'Traces:' \\
      '  [4200] ExploitTest::test_exploit()' \\
      '    |- [2500] ${VAULT}::withdraw(100)' \\
      '    |   |- <- 1000' \\
      '  argusobs_erc20_balance_usdc_attacker_before: 1000' \\
      '  argusobs_erc20_balance_usdc_attacker_after: 5000' \
      '  argus_wrapper_complete'
    exit 0;;
esac`;

const REVERT_TRACE_SCRIPT = `case "$1" in
  install) exit 1;;
  build) echo "Compiler run successful"; exit 0;;
  test)
    printf '%s\\n' \\
      '[FAIL. Reason: revert: Ownable: caller is not the owner (0x08c379a0)]' \\
      'Traces:' \\
      '  [4200] ExploitTest::test_exploit()' \\
      '    |- [2500] ${VAULT}::withdraw(100)' \\
      '    |   |- <- revert: Ownable: caller is not the owner 0x08c379a0'
    exit 1;;
esac`;

const PLAIN_FAIL_SCRIPT = `case "$1" in
  install) exit 1;;
  build) echo "Compiler run successful"; exit 0;;
  test)
    printf '%s\\n' \\
      '[FAIL. Reason: assertion failed: ARGUS:erc20-balance-usdc-attacker: expected increase]' \\
      'Traces:' \\
      '  [4200] ExploitTest::test_exploit()' \\
      '    |- [100] 0x9999999999999999999999999999999999999999::decimals()'
    exit 1;;
esac`;

/** Fake forge whose first `build` fails, then succeeds (repair-round tests). */
const FLAKY_BUILD_SCRIPT = `case "$1" in
  install) exit 1;;
  build)
    root=""
    prev=""
    for arg in "$@"; do if [ "$prev" = "--root" ]; then root="$arg"; fi; prev="$arg"; done
    n=$(cat "$root/.builds" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$root/.builds"
    if [ "$n" -lt 2 ]; then
      echo "Error: Compiler run failed: expected ';' but got '}'" >&2
      echo " --> test/Exploit.t.sol:10:5" >&2
      exit 1
    fi
    echo "Compiler run successful"; exit 0;;
  test)
    printf '%s\\n' \\
      '[PASS] test_exploit() (gas: 12345)' \\
      'Traces:' \\
      '  [4200] ExploitTest::test_exploit()' \\
      '    |- [2500] ${VAULT}::withdraw(100)' \\
      '  argusobs_erc20_balance_usdc_attacker_before: 1000' \\
      '  argusobs_erc20_balance_usdc_attacker_after: 5000' \
      '  argus_wrapper_complete'
    exit 0;;
esac`;

/**
 * Stub LLM. Initial generation: extract the template from the user prompt and
 * fill the editable placeholder. Repair rounds: take CURRENT SOURCE and apply
 * the scripted transform (default: identity).
 */
function llmStub(options: { fill?: string; repairTransform?: (source: string) => string } = {}) {
  const fill = options.fill ?? 'IVault(vault).withdraw(100);';
  let calls = 0;
  return {
    calls: () => calls,
    messages: {
      create: async (params: { messages: Array<{ content: string }> }) => {
        calls++;
        const prompt = params.messages[0].content;
        let source: string;
        if (prompt.includes('TEMPLATE (fill in the marked sections):\n')) {
          source = prompt.split('TEMPLATE (fill in the marked sections):\n')[1];
          source = source.replace('// YOUR EXPLOIT CODE HERE', fill);
        } else if (prompt.includes('CURRENT SOURCE:\n')) {
          source = prompt.split('CURRENT SOURCE:\n')[1].split('\n\nReturn ONLY')[0];
          if (options.repairTransform) source = options.repairTransform(source);
        } else {
          throw new Error('unexpected prompt shape');
        }
        return { content: [{ type: 'text', text: source }] };
      },
    },
  };
}

function pocConfig(workDir: string, rpcClient: ForkJsonRpcClient): PoCConfig {
  return {
    rpcUrl: RPC_URL,
    blockNumber: BLOCK,
    chainId: 1,
    addresses: { vault: VAULT, usdc: USDC },
    workDir,
    rpcClient,
  };
}

// ─── keccak vectors (self-hosted implementation guard) ─────────────────────

describe('keccak-256 test vectors', () => {
  it('matches public reference digests', () => {
    expect(keccak256Hex('')).toBe('0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
    expect(functionSelector('transfer(address,uint256)')).toBe('0xa9059cbb');
    // EIP-1967: bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)
    expect(BigInt(keccak256Hex('eip1967.proxy.implementation')) - 1n)
      .toBe(BigInt(EIP1967_IMPLEMENTATION_SLOT));
  });
});

// ─── §6.2 fork preflight ────────────────────────────────────────────────────

describe('fork preflight (§6.2)', () => {
  it('binds chain, block, deployed code, and a non-secret RPC fingerprint', async () => {
    const result = await performForkPreflight(
      basePreflightConfig, finding, fakeRpcClient(), new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.identity.chainId).toBe(1);
    expect(result.identity.blockNumber).toBe(BLOCK);
    expect(result.identity.blockHash).toBe(BLOCK_HASH);
    expect(result.identity.rpcFingerprint).toBe(rpcFingerprintFor(new SecretValue(RPC_URL), 1));
    // The fingerprint is host+chainId only — the credential path never enters it.
    expect(result.identity.rpcFingerprint).toBe(
      createHash('sha256').update('rpc.example#1').digest('hex'),
    );
    const vaultTarget = result.identity.targets.find((target) => target.address === VAULT);
    expect(vaultTarget?.role).toBe('primary-target');
    expect(vaultTarget?.codeHash).toBe(keccak256Hex(CODE));
  });

  it('resolves EIP-1967 proxies and their implementation code', async () => {
    const implSlot = `0x${'0'.repeat(24)}${IMPL.slice(2)}`;
    const result = await performForkPreflight(
      { ...basePreflightConfig, addresses: { vault: VAULT } },
      finding,
      fakeRpcClient({ storageByAddress: { [VAULT.toLowerCase()]: implSlot } }),
      new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const proxy = result.identity.targets.find((target) => target.address === VAULT);
    expect(proxy?.role).toBe('proxy');
    expect(proxy?.implementation).toBe(IMPL);
    const implementation = result.identity.targets.find((target) => target.role === 'implementation');
    expect(implementation?.address).toBe(IMPL);
    expect(implementation?.codeHash).toBe(keccak256Hex(CODE));
  });

  it.each([
    ['wrong chain', { chainId: '0x2' }, 'chain id'],
    ['missing block', { block: null }, 'not available'],
    ['missing code', { code: '0x' }, 'no deployed code'],
    ['malformed code', { code: '0x0' }, 'no deployed code'],
  ])('fails closed on %s', async (_label, overrides, reason) => {
    const result = await performForkPreflight(
      basePreflightConfig, finding, fakeRpcClient(overrides), new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain(reason);
  });

  it('fails on an unexpected deployed-code hash', async () => {
    const result = await performForkPreflight(
      { ...basePreflightConfig, expectedCodeHashes: { [VAULT.toLowerCase()]: `0x${'0'.repeat(64)}` } },
      finding,
      fakeRpcClient(),
      new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('unexpected code hash');
  });

  it('fails on an unresolved EIP-1967 proxy implementation', async () => {
    const implSlot = `0x${'0'.repeat(24)}${IMPL.slice(2)}`;
    const result = await performForkPreflight(
      { ...basePreflightConfig, addresses: { vault: VAULT } },
      finding,
      fakeRpcClient({
        storageByAddress: { [VAULT.toLowerCase()]: implSlot },
        codeByAddress: { [VAULT.toLowerCase()]: CODE, [IMPL.toLowerCase()]: '0x' },
      }),
      new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('unresolved proxy');
  });

  it('fails on a configured address unrelated to the finding', async () => {
    const result = await performForkPreflight(
      { ...basePreflightConfig, addresses: { vault: VAULT, randomhelper: USDC } },
      finding,
      fakeRpcClient(),
      new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('unrelated');
  });

  it('requires a primary finding target instead of accepting assets alone', async () => {
    const result = await performForkPreflight(
      { ...basePreflightConfig, addresses: { usdc: USDC } },
      finding,
      fakeRpcClient(),
      new SecretValue(RPC_URL),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('no finding-related primary target');
  });

  it('never throws on transport failure — preflight errors are inconclusive', async () => {
    const down: ForkJsonRpcClient = { call: async () => { throw new Error('connection refused'); } };
    const result = await performForkPreflight(basePreflightConfig, finding, down, new SecretValue(RPC_URL));
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('connection refused');
  });
});

// ─── §6.1 one fork mechanism ────────────────────────────────────────────────

describe('second-fork guard (§6.1)', () => {
  const rpcUrl = new SecretValue(RPC_URL);

  it('rejects generated code that creates or selects another fork', () => {
    expect(generatedSourceSafetyError('contract T { function s() public { vm.createFork("mainnet2"); } }', rpcUrl))
      .toContain('one fork mechanism');
    expect(generatedSourceSafetyError('contract T { function s() public { vm.createSelectFork("otherAlias", 100); } }', rpcUrl))
      .toContain('one fork mechanism');
    expect(generatedSourceSafetyError('contract T { function s() public { uint256 f = 0; vm.selectFork(f); } }', rpcUrl))
      .toContain('one fork mechanism');
  });

  it('allows the sanctioned env-alias fork and ignores commented-out fork calls', () => {
    const legit = 'contract T { function s() public { vm.createSelectFork("mainnet", 291); } }';
    expect(generatedSourceSafetyError(legit, rpcUrl)).toBeNull();
    const commented = 'contract T { /* vm.createFork("evil") */ }';
    expect(generatedSourceSafetyError(commented, rpcUrl)).toBeNull();
  });

  it('tags state-forging helpers while leaving credential/fork safety separate', () => {
    for (const code of [
      'deal(token, attacker, 100);',
      'vm.deal(attacker, 100);',
      'hoax(attacker, 100);',
      'vm.store(target, slot, value);',
      'vm.mockCall(target, data, result);',
    ]) {
      const source = `contract T { function testExploit() public { ${code} } }`;
      expect(hasStateForgingPoCAction(source)).toBe(true);
      expect(generatedSourceSafetyError(source, rpcUrl)).toBeNull();
    }
    expect(hasStateForgingPoCAction('contract T { function x() public { Vm(address(vm)).store(a, b, c); } }')).toBe(true);
    expect(hasStateForgingPoCAction('contract T { function x() public { Vm cheat = vm; cheat.etch(a, b); } }')).toBe(true);
    expect(hasStateForgingPoCAction('contract T { function x() public { address(vm).call(abi.encodeWithSignature("store(address,bytes32,bytes32)", a, b, c)); } }')).toBe(true);
    expect(hasStateForgingPoCAction('contract T { /* deal(token, attacker, 100); */ }')).toBe(false);
  });
});

// ─── §6.4 immutable observation harness ─────────────────────────────────────

describe('immutable observation harness (§6.4)', () => {
  const specs = observationSpecsForFinding(finding, { addresses: { vault: VAULT, usdc: USDC } });
  const params: TemplateParams = {
    blockNumber: BLOCK,
    chainId: 1,
    contracts: [{ name: 'vault', address: VAULT }],
    tokens: [{ symbol: 'USDC', address: USDC, interfaceName: 'IERC20' }],
    entryPoint: 'withdraw(uint256)',
    sinkOperation: 'asset transfer',
    exploitPathSummary: 'withdraw reaches an unauthorized transfer',
    economicContext: 'victim principal is lost',
    vulnType: 'access-control',
    observations: specs,
  };

  it('derives an ERC-20 increase observation for economic claims', () => {
    expect(specs).toEqual([{
      id: 'erc20-balance-usdc-attacker',
      subjectRole: 'attacker',
      assetAddress: USDC,
      metric: 'erc20-balance',
      relation: 'increase',
      claimComponent: 'affected-asset',
    }]);
    expect(validateObservationSpecs(specs)).toBeNull();
  });

  it('returns no fabricated balance plan for expected-revert and unsupported claims', () => {
    const dosFinding = {
      ...finding,
      type: 'denial-of-service',
      brokenAssumption: 'A permissionless transaction reverts and freezes withdrawals',
    };
    expect(observationSpecsForFinding(dosFinding, { addresses: { vault: VAULT, usdc: USDC } })).toEqual([]);

    const authFinding = {
      ...finding,
      type: 'access-control',
      brokenAssumption: 'An unauthorized caller changes the protocol administrator',
      exploit_path: {
        ...finding.exploit_path,
        sink_operation: 'administrator storage write',
        data_flow: [{ ...finding.exploit_path.data_flow[0], state_change: 'administrator is overwritten' }],
      },
    };
    expect(observationSpecsForFinding(authFinding, { addresses: { vault: VAULT, usdc: USDC } })).toEqual([]);
  });

  it('renders wrapper-owned capture, ARGUS-id assertions, and structured events', () => {
    const source = genericTemplate(params);
    expect(source).toContain('uint256 __argus_obs0_before = IERC20(');
    expect(source).toContain('assertGt(__argus_obs0_after, __argus_obs0_before, "ARGUS:erc20-balance-usdc-attacker: expected increase");');
    expect(source).toContain('emit log_named_int("argusobs_erc20_balance_usdc_attacker_before"');
    expect(source).toContain('// ==== ARGUS EDITABLE SECTION 0 BEGIN ====');
    expect(source).toContain('_argusExecuteAction();');
    expect(source.indexOf('_argusExecuteAction();')).toBeLessThan(source.indexOf('uint256 __argus_obs0_after'));
    expect(source).toContain('emit log("argus_wrapper_complete");');
  });

  it('confines an editable early return to the action helper', () => {
    const source = genericTemplate(params).replace(
      '// YOUR EXPLOIT CODE HERE',
      'IVault(vault).withdraw(100);\n        return;',
    );
    const wrapper = source.slice(source.indexOf('function test_exploit()'), source.indexOf('function _argusExecuteAction()'));
    const helper = source.slice(source.indexOf('function _argusExecuteAction()'));
    expect(wrapper).not.toMatch(/\breturn\s*;/);
    expect(wrapper.indexOf('_argusExecuteAction();')).toBeLessThan(wrapper.indexOf('__argus_obs0_after'));
    expect(wrapper.indexOf('__argus_obs0_after')).toBeLessThan(wrapper.indexOf('argus_wrapper_complete'));
    expect(helper).toMatch(/\breturn\s*;/);
    expect(findClaimBoundPoCObservation(source, finding)).not.toBeNull();
  });

  it('repair splices only the editable section into a pristine wrapper', () => {
    const template = genericTemplate(params);
    const tampered = template
      .replace(`vm.createSelectFork("mainnet", ${BLOCK});`, 'vm.createSelectFork("mainnet", 1);')
      .replace('// YOUR EXPLOIT CODE HERE', 'IVault(vault).withdraw(100);');

    const sections = extractEditableSections(tampered);
    expect(sections).not.toBeNull();
    const rebuilt = injectEditableSections(template, sections!);
    expect(rebuilt).not.toBeNull();
    // The model's exploit survived; the tampered fork setup did not.
    expect(rebuilt).toContain('IVault(vault).withdraw(100);');
    expect(rebuilt).toContain(`vm.createSelectFork("mainnet", ${BLOCK});`);
    expect(rebuilt).not.toContain('vm.createSelectFork("mainnet", 1);');
  });

  it('rejects model output without intact markers', () => {
    expect(extractEditableSections('contract T {}')).toBeNull();
    expect(extractEditableSections('// ==== ARGUS EDITABLE SECTION 0 BEGIN ====\nx();')).toBeNull();
    const template = genericTemplate(params);
    const sections = new Map([[0, 'x();'], [1, 'y();']]);
    expect(injectEditableSections(template, sections)).toBeNull(); // hallucinated section
  });

  it('rejects zero-delta equality and unrenderable observation forms', () => {
    const base: ObservationSpec = {
      id: 'x', subjectRole: 'attacker', metric: 'erc20-balance', relation: 'increase',
      assetAddress: USDC, claimComponent: 'affected-asset',
    };
    expect(validateObservationSpecs([{ ...base, relation: 'equals' }])).toContain('zero-delta');
    expect(validateObservationSpecs([{ ...base, minimumMagnitude: 0n }])).toContain('minimumMagnitude');
    expect(validateObservationSpecs([{ ...base, assetAddress: undefined }])).toContain('assetAddress');
    expect(validateObservationSpecs([{ ...base, metric: 'event' }])).toContain('event');
    expect(validateObservationSpecs([base, base])).toContain('Duplicate');
  });

  it('recovers runtime observations from structured harness events', () => {
    const output = [
      '  argusobs_erc20_balance_usdc_attacker_before: 1000',
      '  argusobs_erc20_balance_usdc_attacker_after: 5000',
    ].join('\n');
    const observations = parseRuntimeObservations(output, specs, { subjects: { attacker: 'address(this)' } });
    expect(observations).toHaveLength(1);
    expect(observations[0]).toMatchObject({
      id: 'erc20-balance-usdc-attacker',
      metric: 'erc20-balance',
      before: '1000',
      after: '5000',
      delta: '4000',
      claimComponent: 'affected-asset',
    });
  });

  it('rejects embedded or duplicate observation markers', () => {
    const embedded = 'console: argusobs_erc20_balance_usdc_attacker_before: 1\n  argusobs_erc20_balance_usdc_attacker_after: 2';
    expect(parseRuntimeObservations(embedded, specs)).toEqual([]);
    const duplicate = [
      '  argusobs_erc20_balance_usdc_attacker_before: 1',
      '  argusobs_erc20_balance_usdc_attacker_before: 1',
      '  argusobs_erc20_balance_usdc_attacker_after: 2',
    ].join('\n');
    expect(parseRuntimeObservations(duplicate, specs)).toEqual([]);
  });
});

// ─── §6.4 strict-change assertion policy ────────────────────────────────────

describe('strict-change assertion policy (§6.4)', () => {
  const sourceWith = (assertion: string) => `contract T {
    function testExploit() public {
      uint256 beforeBalance = token.balanceOf(attacker);
      vault.withdraw(1);
      uint256 afterBalance = token.balanceOf(attacker);
      ${assertion}
    }
  }`;

  it('removes approximate equality from strict-change evidence (deliberate change)', () => {
    // Deliberate behavior change (§6.4): assertApproxEqAbs/Rel tolerate drift
    // and no longer qualify as strict-change proof of a state delta.
    expect(findClaimBoundPoCObservation(
      sourceWith('assertApproxEqAbs(afterBalance, beforeBalance, 10);'), finding,
    )).toBeNull();
    expect(findClaimBoundPoCObservation(
      sourceWith('assertApproxEqRel(afterBalance, beforeBalance, 1e16);'), finding,
    )).toBeNull();
  });

  it('rejects zero-delta equality forms', () => {
    expect(findClaimBoundPoCObservation(
      sourceWith('assertEq(afterBalance, beforeBalance);'), finding,
    )).toBeNull();
  });

  it('still accepts genuine strict-change assertions', () => {
    expect(findClaimBoundPoCObservation(
      sourceWith('assertGt(afterBalance, beforeBalance);'), finding,
    )).not.toBeNull();
    expect(findClaimBoundPoCObservation(
      sourceWith('assertTrue(afterBalance != beforeBalance);'), finding,
    )).not.toBeNull();
  });
});

// ─── §6.3 execution proof extraction (unit) ─────────────────────────────────

describe('executed target calls (§6.3)', () => {
  const config = pocConfig('/tmp/unused', fakeRpcClient());

  it('extracts the configured-target call with a keccak-derived selector', () => {
    const trace = [
      '[PASS] test_exploit() (gas: 1)',
      `    |- [2500] ${VAULT}::withdraw(100)`,
      `    |- [100] ${USDC}::decimals()`,
    ].join('\n');
    const calls = findExecutedTargetCalls(trace, finding, config);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      address: VAULT,
      method: 'withdraw',
      selector: functionSelector('withdraw(uint256)'),
      traceOffset: 1,
    });
  });

  it('finds nothing when the configured target was never called', () => {
    const trace = `    |- [100] 0x9999999999999999999999999999999999999999::withdraw(100)`;
    expect(findExecutedTargetCalls(trace, finding, config)).toHaveLength(0);
  });

  it('does not parse target-shaped console text as an executed call', () => {
    const trace = `console: [2500] ${VAULT}::withdraw(100)`;
    expect(findExecutedTargetCalls(trace, finding, config)).toEqual([]);
  });

  it('requires a structurally nested configured-target call for reentrancy proof', () => {
    const sequential = findExecutedTargetCalls([
      `    |- [2500] ${VAULT}::withdraw(100)`,
      `    |- [2500] ${VAULT}::withdraw(100)`,
    ].join('\n'), finding, config);
    expect(hasNestedReentrantTargetCall({ targetCalls: sequential })).toBe(false);

    const nested = findExecutedTargetCalls([
      `    |- [2500] ${VAULT}::withdraw(100)`,
      `    |   |- [2500] ${VAULT}::withdraw(100)`,
    ].join('\n'), finding, config);
    expect(hasNestedReentrantTargetCall({ targetCalls: nested })).toBe(true);
  });
});

// ─── §6.2 + §6.3 end-to-end via generatePoC (fake forge, fake RPC) ─────────

describe('generatePoC fork proof integration (§6.2/§6.3/§6.4)', () => {
  it('fails fork-preflight on a chain mismatch before any execution', async () => {
    const { workDir } = await fakeForge(PASS_TRACE_SCRIPT);
    const result = await generatePoC(
      finding, pocConfig(workDir, fakeRpcClient({ chainId: '0x2' })), llmStub() as never,
    );
    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('fork-preflight');
    expect(result.failureReason).toContain('chain id');
  });

  it('populates a full execution proof on success', async () => {
    const { workDir } = await fakeForge(PASS_TRACE_SCRIPT);
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), llmStub() as never);

    expect(result.success).toBe(true);
    expect(result.forkIdentity?.blockNumber).toBe(BLOCK);
    const proof = result.executionProof;
    expect(proof).toBeDefined();
    expect(proof?.findingId).toBe(finding.id);
    expect(proof?.claimHash).toBe(pocClaimHash(finding));
    expect(proof?.sourceHash).toBe(createHash('sha256').update(result.testSource!).digest('hex'));
    expect(proof?.executedTest).toContain('Exploit_');
    expect(proof?.executedTestCount).toBe(1);
    // The traced call to the configured target is the proof's core evidence.
    expect(proof?.targetCalls).toHaveLength(1);
    expect(proof?.targetCalls[0]).toMatchObject({
      address: VAULT,
      method: 'withdraw',
      selector: functionSelector('withdraw(uint256)'),
    });
    // Runtime observations recovered from the immutable wrapper's events.
    expect(proof?.observations).toHaveLength(1);
    expect(proof?.observations[0]).toMatchObject({ before: '1000', after: '5000', delta: '4000' });
    // The trace hash covers the full forge output (short trace here → the
    // truncated copy on the result is identical).
    expect(proof?.traceHash).toBe(
      createHash('sha256').update(result.execution!.trace!).digest('hex'),
    );
    expect(result.testSource).toContain('interface IVault');
    expect(result.testSource).toContain('function withdraw(uint256) external payable;');
  });

  it('a compiler repair round cannot alter the immutable harness sections', async () => {
    const { workDir } = await fakeForge(FLAKY_BUILD_SCRIPT);
    // The "repair" tampers with setUp (fork block) AND fills the editable
    // section; only the editable content may survive.
    const client = llmStub({
      repairTransform: (source) => source.replace(
        `vm.createSelectFork("mainnet", ${BLOCK});`,
        'vm.createSelectFork("mainnet", 1);',
      ),
    });
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), client as never);

    expect(result.success).toBe(true);
    expect(result.compilerRounds.length).toBeGreaterThanOrEqual(2);
    expect(result.testSource).toContain(`vm.createSelectFork("mainnet", ${BLOCK});`);
    expect(result.testSource).not.toContain('vm.createSelectFork("mainnet", 1);');
    expect(result.testSource).toContain('IVault(vault).withdraw(100);');
  });

  it('retains state-forging casts as triage-only source without compiling them', async () => {
    const { workDir } = await fakeForge(PASS_TRACE_SCRIPT);
    const result = await generatePoC(
      finding,
      pocConfig(workDir, fakeRpcClient()),
      llmStub({ fill: 'Vm(address(vm)).store(address(vault), bytes32(0), bytes32(uint256(1)));' }) as never,
    );
    expect(result.success).toBe(false);
    expect(result.triageOnly?.reasons).toContain('state-forging');
    expect(result.testSource).toContain('Vm(address(vm)).store');
    expect(result.compilerRounds).toEqual([]);
  });

  it('applies the source credential guard before retaining a triage-only harness', async () => {
    const { workDir } = await fakeForge(PASS_TRACE_SCRIPT);
    const result = await generatePoC(
      finding,
      pocConfig(workDir, fakeRpcClient()),
      llmStub({
        fill: 'Vm(address(vm)).store(address(vault), bytes32(0), bytes32(uint256(1))); // https://untrusted.invalid/key',
      }) as never,
    );
    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('harness');
    expect(result.failureReason).toContain('URL-shaped');
    expect(result.testSource).toBeUndefined();
  });

  it('rejects generation output that drops the editable-section markers', async () => {
    const { workDir } = await fakeForge(PASS_TRACE_SCRIPT);
    const bare = { messages: { create: async () => ({ content: [{ type: 'text', text: `contract T { function test_exploit() public { vault.withdraw(1); assertGt(x, 0); } }` }] }) } };
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), bare as never);
    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('reasoning');
    expect(result.failureReason).toContain('ARGUS EDITABLE SECTION');
  });

  it('a passing run without a traced configured-target call is not a proof (§6.3)', async () => {
    const noTargetCallScript = `case "$1" in
  install) exit 1;;
  build) exit 0;;
  test)
    printf '%s\\n' '[PASS] test_exploit() (gas: 1)' '  argusobs_erc20_balance_usdc_attacker_before: 1' '  argusobs_erc20_balance_usdc_attacker_after: 2'
    exit 0;;
esac`;
    const { workDir } = await fakeForge(noTargetCallScript);
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), llmStub() as never);
    expect(result.success).toBe(false);
    expect(result.executionProof).toBeUndefined();
    expect(result.failureReason).toContain('execution proof');
  });
});

// ─── §6.5 true counterexamples ──────────────────────────────────────────────

function ledgerFinding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-fork',
    type: 'access-control',
    severity: 'high',
    confidence: 0.8,
    chain: 'evm',
    file: 'src/Vault.sol',
    lines: [12, 18],
    function: 'withdraw',
    codeSnippet: 'function withdraw(uint amount) public { token.transfer(msg.sender, amount); }',
    description: 'Attacker-controlled caller reaches token transfer.',
    brokenAssumption: 'withdraw() must enforce access control.',
    exploitScenario: ['Attacker calls withdraw(100)'],
    validated: false,
    excluded: false,
    recommendation: 'Add access control.',
    references: [],
    trace_id: 'trace',
    audit_id: 'audit',
    perspective: 'test',
    hunterExploitPath: {
      entryPoint: 'Vault.sol:12:Vault.withdraw',
      sinkOperation: 'token.transfer',
      attackerControlAtSink: 'full',
    },
    ...overrides,
  };
}

function ledgerFalsification(overrides: Partial<FalsificationResult> = {}): FalsificationResult {
  return {
    finding_id: 'F-fork',
    trace_id: 'trace',
    survived: true,
    status: 'needs-poc',
    proofLevel: 'static',
    reportabilityBlocker: 'Executable proof required',
    attempts: [],
    ...overrides,
  };
}

describe('true counterexamples (§6.5)', () => {
  const qualifiedCounterexampleResult = (): PoCResult => ({
    findingId: finding.id,
    success: false,
    compilerRounds: [],
    failureCategory: 'invariant',
    failureReason: 'deterministic guard dominates every entry path',
    counterexample: {
      kind: 'necessary-premise-blocked',
      fork: {
        chainId: 1,
        blockNumber: BLOCK,
        blockHash: BLOCK_HASH,
        rpcFingerprint: 'fp',
        targets: [{ role: 'primary-target', address: VAULT, codeHash: 'code' }],
      },
      reachedEntryPoint: true,
      blocker: { targetAddress: VAULT, selector: functionSelector('withdraw(uint256)'), guardId: 'onlyOwner', sourceLocation: 'src/Vault.sol:12' },
      invalidatedPremise: 'onlyOwner dominates every path to the transfer sink',
      coverage: { mode: 'necessary-premise', alternativesChecked: ['direct', 'relay'], residualPaths: [] },
    },
  });

  it('keeps a target revert inconclusive because one execution does not exhaust callers or parameters', async () => {
    const { workDir } = await fakeForge(REVERT_TRACE_SCRIPT);
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), llmStub() as never);

    expect(result.success).toBe(false);
    expect(result.counterexample).toBeUndefined();
    const f = ledgerFinding({ falsification: ledgerFalsification() });
    expect(result.triageOnly?.reviewRequired).toBe(true);
    expect(pocAttemptRecord(f, result, false).result.disposition).toBe('triage-only');
  });

  it('a merely-failing test produces NO counterexample and stays inconclusive', async () => {
    const { workDir } = await fakeForge(PLAIN_FAIL_SCRIPT);
    const result = await generatePoC(finding, pocConfig(workDir, fakeRpcClient()), llmStub() as never);

    expect(result.success).toBe(false);
    expect(result.counterexample).toBeUndefined();

    const f = ledgerFinding({ falsification: ledgerFalsification() });
    const record = pocAttemptRecord(f, result, false);
    expect(record.result.disposition).toBe('triage-only');
    if (record.result.disposition === 'triage-only') {
      expect(record.result.candidateEvidence?.outcome).toBe('inconclusive');
    }
  });

  it('no counterexample without preflight fork identity or entry-point reach', () => {
    const config = pocConfig('/tmp/unused', fakeRpcClient());
    const failedExecution = {
      passed: false,
      output: 'x',
      revertReason: 'revert: Ownable: caller is not the owner',
      balanceDeltas: [],
      trace: `    |- [2500] ${VAULT}::withdraw(100)`,
      traceHash: 't',
    };
    // No fork identity → no counterexample.
    expect(derivePoCCounterexample(failedExecution, finding, config, undefined)).toBeNull();
    // Fork identity but the entry point was never reached → no counterexample.
    const noReach = { ...failedExecution, trace: '    |- [1] 0x9999999999999999999999999999999999999999::decimals()' };
    expect(derivePoCCounterexample(noReach, finding, config, {
      chainId: 1, blockNumber: BLOCK, blockHash: BLOCK_HASH, rpcFingerprint: 'fp', targets: [],
    })).toBeNull();
    // An unidentified revert ("Unknown revert") → no counterexample.
    const unknownRevert = { ...failedExecution, revertReason: 'Unknown revert' };
    expect(derivePoCCounterexample(unknownRevert, finding, config, {
      chainId: 1, blockNumber: BLOCK, blockHash: BLOCK_HASH, rpcFingerprint: 'fp', targets: [],
    })).toBeNull();
  });

  it('retains a deterministically qualified counterexample for explicit review', () => {
    const result = qualifiedCounterexampleResult();
    const f = ledgerFinding({ falsification: ledgerFalsification() });
    const record = pocAttemptRecord(f, result, false);
    expect(record.result.disposition).toBe('triage-only');
    expect(record.outcomeStatus).not.toBe('disproved');
    if (record.result.disposition !== 'triage-only') return;
    expect(record.result.candidateEvidence?.outcome).toBe('counterexample');
    expect(record.result.candidateEvidence?.counterexample?.kind).toBe('necessary-premise-blocked');
    expect(record.result.candidateEvidence?.counterexample?.fork?.blockNumber).toBe(BLOCK);

    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.technical).toBe('candidate');
    expect(derived.negative).toBeUndefined();
  });

  it('an unreviewed counterexample cannot contest or demote positive adjudication', () => {
    const result = qualifiedCounterexampleResult();
    const f = ledgerFinding({
      falsification: ledgerFalsification({ status: 'confirmed', proofLevel: 'static' }),
    });
    const seeded = seedEvidenceFromFalsification(f);
    expect(seeded[0].result.disposition).toBe('adjudicated');
    const beforeReview = reduceFindingEvidence(f, seeded);

    const attempts = appendProofAttempt(seeded, pocAttemptRecord(f, result, false));
    const derived = reduceFindingEvidence(f, attempts);
    // Positive model adjudication is itself triage-only until a verified
    // artifact exists. The unreviewed PoC candidate must leave that state
    // exactly unchanged rather than contesting or demoting it.
    expect(derived.technical).toBe('candidate');
    expect(derived.status).toBe('triage');
    expect(derived.technical).toBe(beforeReview.technical);
    expect(derived.status).toBe(beforeReview.status);
    expect(derived.negative).toBeUndefined();
  });

  it('retains fork-preflight failures as verdict-free triage diagnostics', () => {
    const f = ledgerFinding({ falsification: ledgerFalsification() });
    const record = pocAttemptRecord(f, {
      findingId: f.id,
      success: false,
      compilerRounds: [],
      failureCategory: 'fork-preflight',
      failureReason: 'fork preflight: RPC chain id 2 != configured chain id 1',
    }, false);
    expect(record.result.disposition).toBe('triage-only');
    if (record.result.disposition === 'triage-only') {
      expect(record.result.diagnostics).toContainEqual(expect.objectContaining({ kind: 'poc-fork-preflight' }));
    }
  });
});
