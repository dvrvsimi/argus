import { describe, expect, it } from 'vitest';

import { detectSourceNotLoadedSelfAck, assessSourceReadGate, runSourceReadGate, __test } from '../../src/verify/source-read-gate.js';
import type { FindingV2 } from '../../src/types/index.js';

const { CLASSIFIERS, claimTextFor, checkSourceNotLoadedSelfAck, findPresence } = __test;

function sourceReadWarnings(...args: Parameters<typeof runSourceReadGate>): string[] | null {
  const assessment = assessSourceReadGate(args[0], args[1], args[2]);
  expect(assessment.rejection).toBeNull();
  expect(runSourceReadGate(args[0], args[1], args[2])).toBeNull();
  return assessment.warnings.length ? assessment.warnings : null;
}


function makeFinding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-test',
    type: overrides.type ?? 'access-control',
    severity: overrides.severity ?? 'high',
    confidence: 0.5,
    chain: 'evm',
    file: overrides.file ?? 'contracts/Foo.sol',
    lines: overrides.lines ?? [10, 12],
    function: overrides.function ?? 'initialize',
    codeSnippet: overrides.codeSnippet ?? 'function initialize() public {}',
    description: overrides.description ?? '',
    brokenAssumption: overrides.brokenAssumption ?? '',
    exploitScenario: overrides.exploitScenario ?? [],
    prerequisites: overrides.prerequisites ?? [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit-1',
    ...overrides,
  } as FindingV2;
}

describe('source-read gate — classifiers', () => {
  it('has the expected classifier IDs', () => {
    const ids = CLASSIFIERS.map((c) => c.id);
    expect(ids).toContain('missing-initializer-guard');
    expect(ids).toContain('missing-reentrancy-guard');
    expect(ids).toContain('missing-access-control');
    expect(ids).toContain('selector-collision-documented');
    expect(ids).toContain('missing-deadline');
    expect(ids).toContain('missing-zero-address');
    expect(ids).toContain('fee-bps-uncapped');
    expect(ids).toContain('safemath-not-needed-0.8');
    expect(ids).toContain('unchecked-signature');
  });
});

describe('source-read gate — missing-initializer', () => {
  it('kills when file contains an isInitialized re-init guard', () => {
    const finding = makeFinding({
      file: 'contracts/GraphTokenLockWallet.sol',
      type: 'proxy-uninitialized',
      description: 'initialize() lacks initializer modifier — anyone can reinitialize the contract',
      brokenAssumption: 'no reinit guard',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/GraphTokenLockWallet.sol',
      [
        '// SPDX-License-Identifier: MIT',
        'contract GraphTokenLockWallet is GraphTokenLock {',
        '  function initialize() public {',
        '    require(!isInitialized, "already initialized");',
        '    isInitialized = true;',
        '  }',
        '}',
      ].join('\n'),
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-initializer-guard');
    expect(result![0]).toMatch(/line\(s\)\s+\d+/);
  });

  it('kills on initializer modifier presence in deployed signature line', () => {
    const finding = makeFinding({
      type: 'proxy-uninitialized',
      description: 'directly initializable — initialize can be called twice',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/Foo.sol',
      'function initialize() initializer public {\n  // ...\n}',
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-initializer-guard');
  });

  it('does not fire on a finding that does not claim missing initializer', () => {
    const finding = makeFinding({
      description: 'rounding loss in fee math',
      brokenAssumption: 'rounding favors attacker',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set('contracts/Foo.sol', 'function foo() public {}');
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — missing-reentrancy-guard', () => {
  it('kills when nonReentrant is present in the file', () => {
    const finding = makeFinding({
      type: 'reentrancy-classic',
      description: 'collect() is missing reentrancy guard; vulnerable to cross-contract reentrancy',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/Foo.sol',
      'function collect() external nonReentrant {\n  // ...\n}',
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-reentrancy-guard');
  });

  it('does not fire when the file does not include any reentrancy primitive', () => {
    const finding = makeFinding({
      description: 'missing reentrancy guard',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set('contracts/Foo.sol', 'function foo() public {}');
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — missing-access-control', () => {
  it('kills when onlyOwner is present', () => {
    const finding = makeFinding({
      type: 'access-control-missing',
      description: 'setReclaimAddress lacks access control — anyone can call it',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/Foo.sol',
      'function setReclaimAddress(address a) external onlyOwner {\n  reclaim = a;\n}',
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-access-control');
  });

  it('kills when require(msg.sender == ...) is present', () => {
    const finding = makeFinding({
      description: 'unprotected privileged function — any account can invoke',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/Foo.sol',
      'function setX(uint x) external {\n  require(msg.sender == governor, "only governor");\n}',
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
  });

  it('does not kill from an unrelated guard far outside the cited function window', () => {
    const finding = makeFinding({
      type: 'access-control-missing',
      description: 'dangerous lacks access control — anyone can call it',
      function: 'dangerous',
      lines: [31, 33],
      codeSnippet: 'function dangerous() external { value = 1; }',
    });
    const lines = [
      'contract Foo {',
      '  function setOwner(address owner) external onlyOwner {',
      '    _owner = owner;',
      '  }',
      ...Array.from({ length: 25 }, (_, index) => `  function filler${index}() external {}`),
      '  function dangerous() external {',
      '    value = 1;',
      '  }',
      '}',
    ];
    const fileContentMap = new Map<string, string>();
    fileContentMap.set('contracts/Foo.sol', lines.join('\n'));

    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).toBeNull();
  });

  it('does not kill from a guard on an immediately adjacent function', () => {
    const finding = makeFinding({
      type: 'access-control-missing',
      description: 'dangerous lacks access control — anyone can call it',
      function: 'dangerous',
      lines: [5, 7],
      codeSnippet: 'function dangerous() external { value = 1; }',
    });
    const fileContentMap = new Map<string, string>([[
      'contracts/Foo.sol',
      [
        'contract Foo {',
        '  function guarded() external onlyOwner {',
        '    value = 2;',
        '  }',
        '  function dangerous() external {',
        '    value = 1;',
        '  }',
        '}',
      ].join('\n'),
    ]]);

    expect(sourceReadWarnings(finding, { fileContentMap }, 'span-1')).toBeNull();
  });

  it('does not let braces in a string widen the cited function into its neighbour', () => {
    const finding = makeFinding({
      type: 'access-control-missing',
      description: 'dangerous lacks access control — anyone can call it',
      function: 'dangerous',
      lines: [2, 4],
    });
    const fileContentMap = new Map<string, string>([[
      'contracts/Foo.sol',
      [
        'contract Foo {',
        '  function dangerous() external {',
        '    require(enabled, "literal { brace");',
        '  }',
        '  function guarded() external onlyOwner {}',
        '}',
      ].join('\n'),
    ]]);

    expect(sourceReadWarnings(finding, { fileContentMap }, 'span-1')).toBeNull();
  });
});

describe('source-read gate — selector collision', () => {
  it('kills when NatSpec documents the collision intent', () => {
    const finding = makeFinding({
      file: 'contracts/HorizonStaking.sol',
      type: 'proxy-function-clashing',
      description: 'function selector collision between Horizon and legacy staking',
    });
    const fileContentMap = new Map<string, string>();
    fileContentMap.set(
      'contracts/HorizonStaking.sol',
      [
        '/// @dev Selector collision avoidance is enforced between Horizon and legacy paths.',
        'contract HorizonStaking {',
        '  function slash() external {}',
        '}',
      ].join('\n'),
    );
    const result = sourceReadWarnings(finding, { fileContentMap }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('selector-collision-documented');
  });
});

describe('source-read gate — self-acknowledgment', () => {
  it.each([
    ['source was loaded and reviewed', false],
    ['I read the source implementation before assessing it', false],
    ['source was not loaded', true],
    ['the source file has never been inspected', true],
    ['I could not read the source file', true],
    ["I couldn't verify against the implementation", true],
    ['the source could not be loaded', true],
    ['contracts/Vault.sol cannot be read', true],
    ['analysis proceeded without reading the source', true],
  ])('classifies %j without matching affirmative source reads', (text, expected) => {
    expect(detectSourceNotLoadedSelfAck(text) !== null).toBe(expected);
  });

  it('kills when the candidate admits source was not loaded', () => {
    const finding = makeFinding({
      reasoning: {
        hypothesis: {
          source: 'hunter_discovery',
          trigger: 'guess',
          initial_confidence: 'medium',
        },
        evidence_for: ['Patterns suggest the bug'],
        evidence_against: ['RecurringCollector source was not loaded in this pass'],
        resolution: 'reported',
        resolution_reason: 'flagged for follow-up',
      },
    });
    const result = checkSourceNotLoadedSelfAck(finding);
    expect(result).not.toBeNull();
    expect(result!.status).toBe('gate-rejected');
    expect(result!.attempts[0].evidence).toContain('source was not loaded');
  });

  it('runs first in runSourceReadGate without needing the file', () => {
    const finding = makeFinding({
      brokenAssumption: 'did not read RecurringCollector.sol before flagging',
    });
    const result = sourceReadWarnings(finding, { fileContentMap: new Map() }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('incomplete source inspection');
  });

  it('does not fire on neutral text', () => {
    const finding = makeFinding({
      description: 'rounding loss occurs in the fee math',
    });
    const result = checkSourceNotLoadedSelfAck(finding);
    expect(result).toBeNull();
  });
});

describe('source-read gate — claimTextFor', () => {
  it('joins type, description, brokenAssumption, scenarios, reasoning fields', () => {
    const finding = makeFinding({
      type: 'access-control-missing',
      description: 'desc',
      brokenAssumption: 'broken',
      exploitScenario: ['step1', 'step2'],
      prerequisites: ['preA'],
      reasoning: {
        hypothesis: { source: 'hunter_discovery', trigger: 't', initial_confidence: 'high' },
        evidence_for: ['evidence_for_1'],
        evidence_against: ['evidence_against_1'],
        resolution: 'reported',
        resolution_reason: 'reason1',
      },
    });
    const text = claimTextFor(finding);
    expect(text).toContain('access-control');
    expect(text).toContain('desc');
    expect(text).toContain('broken');
    expect(text).toContain('step1');
    expect(text).toContain('preA');
    expect(text).toContain('evidence_for_1');
    expect(text).toContain('evidence_against_1');
    expect(text).toContain('reason1');
  });
});

describe('source-read gate — findPresence', () => {
  it('reports line numbers for each match', () => {
    const content = [
      'line 1',
      'line 2 nonReentrant here',
      'line 3',
      'line 4 ReentrancyGuard here',
    ].join('\n');
    const lines = content.split('\n');
    const result = findPresence(content, lines, [/nonReentrant/g, /ReentrancyGuard/g]);
    expect(result.lineNumbers).toEqual([2, 4]);
    expect(result.snippets[0]).toContain('nonReentrant');
    expect(result.snippets[1]).toContain('ReentrancyGuard');
  });

  it('returns empty when nothing matches', () => {
    const result = findPresence('plain text', ['plain text'], [/missing-thing/g]);
    expect(result.lineNumbers).toEqual([]);
  });
});

describe('source-read gate — returns null when file not in map', () => {
  it('passes through when the cited file is absent', () => {
    const finding = makeFinding({
      file: 'contracts/Unknown.sol',
      description: 'missing reentrancy guard',
    });
    const result = sourceReadWarnings(finding, { fileContentMap: new Map() }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — missing-deadline', () => {
  it('kills when a require(block.timestamp <= deadline) is present', () => {
    const finding = makeFinding({
      file: 'contracts/Router.sol',
      description: 'swap is missing deadline parameter — transaction may be delayed indefinitely',
    });
    const map = new Map<string, string>([[
      'contracts/Router.sol',
      'function swap(uint256 amount, uint256 deadline) external {\n  require(block.timestamp <= deadline, "expired");\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-deadline');
  });

  it('kills on Expired custom error', () => {
    const finding = makeFinding({
      description: 'no deadline enforcement — anyone can replay later',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'function permit(uint256 deadline) external {\n  if (block.timestamp > deadline) revert Expired();\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });

  it('does not fire when description is about a different topic', () => {
    const finding = makeFinding({ description: 'rounding loss in fee math' });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'function f() external { require(block.timestamp <= deadline); }',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — missing-zero-address', () => {
  it('kills when require(addr != address(0)) is present', () => {
    const finding = makeFinding({
      file: 'contracts/Vault.sol',
      description: 'constructor accepts the zero address — owner can be set to the zero address',
    });
    const map = new Map<string, string>([[
      'contracts/Vault.sol',
      'constructor(address _owner) {\n  require(_owner != address(0), "zero");\n  owner = _owner;\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('missing-zero-address');
  });

  it('kills on InvalidAddress custom error', () => {
    const finding = makeFinding({
      description: 'recipient can be set to the zero address',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'function setRecipient(address r) external {\n  if (r == address(0)) revert InvalidAddress();\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });

  it('does not fire when description is unrelated', () => {
    const finding = makeFinding({ description: 'reentrancy classic' });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'constructor(address _o) { require(_o != address(0)); }',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — fee-bps-uncapped', () => {
  it('kills when a MAX_FEE constant is enforced', () => {
    const finding = makeFinding({
      file: 'contracts/Treasury.sol',
      description: 'admin can drain via fee — fee is not bounded',
    });
    const map = new Map<string, string>([[
      'contracts/Treasury.sol',
      'uint256 constant MAX_FEE_BPS = 1000;\nfunction setFee(uint256 f) external onlyOwner {\n  require(f <= MAX_FEE_BPS, "too high");\n  fee = f;\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('fee-bps-uncapped');
  });

  it('kills on FeeTooHigh custom error', () => {
    const finding = makeFinding({
      description: 'no upper bound on fee — admin can set fee to 100%',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'function setBps(uint256 b) external {\n  if (b > 10000) revert FeeTooHigh();\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });
});

describe('source-read gate — safemath-not-needed-0.8', () => {
  it('kills on Solidity 0.8.x pragma when overflow is claimed', () => {
    const finding = makeFinding({
      file: 'contracts/Token.sol',
      description: 'integer overflow on transfer — uint256 can wrap',
    });
    const map = new Map<string, string>([[
      'contracts/Token.sol',
      '// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Token {\n  function transfer(uint256 amt) external {}\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('safemath-not-needed-0.8');
  });

  it('kills on explicit SafeMath import for pre-0.8 code', () => {
    const finding = makeFinding({
      description: 'no SafeMath — arithmetic overflow possible',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'pragma solidity ^0.7.6;\nimport "@openzeppelin/contracts/math/SafeMath.sol";\ncontract Foo {\n  using SafeMath for uint256;\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });

  it('does not fire on plain 0.7 contract without SafeMath', () => {
    const finding = makeFinding({
      description: 'integer overflow possible on add',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'pragma solidity ^0.7.0;\ncontract Foo { function f(uint256 a, uint256 b) external pure returns (uint256) { return a + b; } }',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).toBeNull();
  });
});

describe('source-read gate — unchecked-signature', () => {
  it('kills when ecrecover is present', () => {
    const finding = makeFinding({
      file: 'contracts/Permit.sol',
      description: 'signature is not verified — anyone can submit signature',
    });
    const map = new Map<string, string>([[
      'contracts/Permit.sol',
      'function permit(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {\n  address signer = ecrecover(digest, v, r, s);\n  require(signer == owner, "bad sig");\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
    expect(result![0]).toContain('unchecked-signature');
  });

  it('kills when ECDSA.recover is used', () => {
    const finding = makeFinding({
      description: 'missing ecrecover check on submitted signature',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";\nfunction submit(bytes32 h, bytes calldata sig) external {\n  address s = ECDSA.recover(h, sig);\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });

  it('kills on SignatureChecker.isValidSignatureNow', () => {
    const finding = makeFinding({
      description: 'EIP-712 check missing — signature can be forged',
    });
    const map = new Map<string, string>([[
      'contracts/Foo.sol',
      'function check(address signer, bytes32 h, bytes calldata sig) external view {\n  require(SignatureChecker.isValidSignatureNow(signer, h, sig));\n}',
    ]]);
    const result = sourceReadWarnings(finding, { fileContentMap: map }, 'span-1');
    expect(result).not.toBeNull();
  });
});
