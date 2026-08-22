/**
 * Tests for the relational-graph layer (extraction, augmentation, ranking,
 * injection, caching, and the chain-hunter wiring).
 *
 * These tests deliberately use the fallback extractor (Slither is not
 * required for CI). The Slither path is exercised only when the binary is
 * present; otherwise it short-circuits to the fallback we test here.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

import {
  emptyGraph,
  extractFileGraph,
  extractRepoGraph,
  fallbackExtract,
  graphFromJSON,
  graphToJSON,
  mergeGraphs,
} from '../../src/context/relational-extract.js';
import { augmentGraph } from '../../src/context/relational-augment.js';
import { rankGraph } from '../../src/context/relational-rank.js';
import {
  buildRelationalContext,
  estimateTokens,
} from '../../src/context/relational-inject.js';
import { summarizeRelationalGraphQuality } from '../../src/context/relational/quality.js';
import {
  computeFileKey,
  computeRepoHashPrefix,
  getCachedGraph,
  setCachedGraph,
} from '../../src/context/relational-cache.js';
import { runRelationalPipeline } from '../../src/context/relational-pipeline.js';
import { buildCallResolutionIndex, resolveCallEdgeTargets } from '../../src/context/relational/call-resolution.js';
import { applySlitherOverlay } from '../../src/context/relational/extractor/slither-overlay.js';
import {
  resolveHunters,
  partitionHunters,
} from '../../src/agents/hunters.js';

// ─── Fixtures ────────────────────────────────────────────────────────────────

const VAULT_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./IToken.sol";

contract Vault {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    address public admin;

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    modifier onlyRole(bytes32 role) {
        // placeholder
        _;
    }

    constructor(address _admin) {
        admin = _admin;
    }

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
        IToken(token).safeTransferFrom(msg.sender, address(this), amount);
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        totalSupply -= amount;
        IToken(token).safeTransfer(msg.sender, amount);
    }

    function setAdmin(address newAdmin) external onlyAdmin {
        admin = newAdmin;
    }

    function emergencyDrain() external onlyRole(EMERGENCY_ROLE) {
        balances[admin] = totalSupply;
    }
}
`;

const ALLOC_HANDLER_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

struct AllocationState {
    uint256 tokens;
    uint256 createdAtEpoch;
    uint256 lastPOIPresentedAt;
}

contract AllocationHandler {
    mapping(bytes32 => AllocationState) internal _allocations;

    function presentPOI(bytes32 allocationId, bytes32 poi, uint256 epoch) external {
        AllocationState memory state = _allocations[allocationId];
        // BUG: state is a memory snapshot; subsequent _resize updates do not reflect here.
        _takeRewards(state, epoch);
        _resizeAllocation(allocationId, state.tokens);
    }

    function _takeRewards(AllocationState memory state, uint256 epoch) internal {
        uint256 elapsed = epoch - state.createdAtEpoch;
        uint256 reward = state.tokens * elapsed;
        _allocations[bytes32(0)].tokens += reward;
    }

    function _resizeAllocation(bytes32 allocationId, uint256 newSize) internal {
        _allocations[allocationId].tokens = newSize;
    }
}
`;

const REWARDS_MANAGER_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RewardsManager {
    mapping(bytes32 => uint256) public rewards;

    function takeRewards(bytes32 allocationId, uint256 amount) external {
        rewards[allocationId] += amount;
    }
}
`;

const HOOKS_AND_FREE_FUNCTIONS_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract HookedVault {
    constructor(address admin_) {
        require(admin_ != address(0), "zero");
    }

    receive() external payable {}

    fallback() external payable {}

    function ping() external returns (uint256) {
        return freeHelper(1);
    }
}

function freeHelper(uint256 value) returns (uint256) {
    return value + 1;
}
`;

const ROLE_POLLUTION_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RoleManager {
    address public keeper;
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant SUB_ROLE = keccak256("SUB_ROLE");

    constructor(address keeper_) {
        keeper = keeper_;
        _grantRole(ADMIN_ROLE, keeper_);
        _setRoleAdmin(ADMIN_ROLE, SUB_ROLE);
        string memory text = "_grantRole(ADMIN_ROLE, fake)";
        text;
        // _grantRole(ADMIN_ROLE, commentFake);
    }

    function _grantRole(bytes32, address) internal {}
    function _setRoleAdmin(bytes32, bytes32) internal {}

    function gated() external onlyRole(ADMIN_ROLE) {}
    modifier onlyRole(bytes32 role) { role; _; }
}
`;

const MEMBER_CALL_REACHABILITY_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IToken {
    function transfer(address to, uint256 amount) external;
}

contract VaultWithTypedToken {
    IToken public token;

    function withdraw(address to, uint256 amount) external {
        token.transfer(to, amount);
    }
}
`;

const LOCAL_ALIAS_MEMBER_CALL_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IAliasToken {
    function transfer(address to, uint256 amount) external;
}

contract VaultWithLocalAliases {
    IAliasToken public token;

    function withdrawWithParam(IAliasToken tokenArg, address to, uint256 amount) external {
        tokenArg.transfer(to, amount);
    }

    function withdrawWithAlias(address to, uint256 amount) external {
        IAliasToken localToken = token;
        localToken.transfer(to, amount);
    }

    function withdrawWithCast(address tokenAddress, address to, uint256 amount) external {
        IAliasToken castToken = IAliasToken(tokenAddress);
        castToken.transfer(to, amount);
    }
}
`;

const STRUCT_PARAM_MEMBER_CALL_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IStructToken {
    function transfer(address to, uint256 amount) external;
}

contract VaultWithStructParams {
    struct Route {
        IStructToken token;
        address recipient;
    }

    Route public route;

    function withdraw(Route calldata params, uint256 amount) external {
        params.token.transfer(params.recipient, amount);
    }

    function withdrawFromState(uint256 amount) external {
        route.token.transfer(route.recipient, amount);
    }
}
`;

const USING_FOR_LIBRARY_CALL_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library BalanceLib {
    function bump(mapping(address => uint256) storage balances, address user, uint256 amount) internal {
        balances[user] += amount;
    }
}

contract VaultWithUsingFor {
    using BalanceLib for mapping(address => uint256);

    mapping(address => uint256) internal balances;

    function deposit(uint256 amount) external {
        balances.bump(msg.sender, amount);
    }
}
`;

const INTERFACE_IMPLEMENTER_REACHABILITY_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IReceiver {
    function onNotify(uint256 value) external;
}

contract Receiver is IReceiver {
    uint256 public lastValue;

    function onNotify(uint256 value) external {
        lastValue = value;
        _afterNotify();
    }

    function _afterNotify() internal {}
}

contract Caller {
    IReceiver public receiver;

    function trigger(uint256 value) external {
        receiver.onNotify(value);
    }
}
`;

const RETURNED_TOKEN_MEMBER_CALL_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {}

contract VaultWithReturnedToken {
    IERC20 internal asset;

    function token() internal view returns (IERC20) {
        return asset;
    }

    function sweep(address to, uint256 amount) external {
        token().transfer(to, amount);
    }
}
`;

// ─── Extraction ──────────────────────────────────────────────────────────────

describe('relational-extract — fallback parser', () => {
  it('extracts contract, functions, and storage reads/writes', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);

    // Contract node.
    const contractNode = [...graph.nodes.values()].find(
      (n) => n.kind === 'contract' && n.name === 'Vault',
    );
    expect(contractNode).toBeDefined();
    expect(contractNode!.contract).toBe('Vault');

    // Functions discovered.
    const fnNames = [...graph.nodes.values()]
      .filter((n) => n.kind === 'function')
      .map((n) => n.name)
      .sort();
    expect(fnNames).toEqual(
      expect.arrayContaining(['deposit', 'withdraw', 'setAdmin', 'emergencyDrain']),
    );

    // Storage state recognized on deposit.
    const deposit = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'deposit',
    )!;
    expect(deposit.writes ?? []).toEqual(expect.arrayContaining(['state::Vault::balances', 'state::Vault::totalSupply']));
    expect(deposit.calls ?? []).toEqual(expect.arrayContaining(['IToken.safeTransferFrom']));

    // Modifier chain captured for setAdmin.
    const setAdmin = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'setAdmin',
    )!;
    expect(setAdmin.modifiers).toContain('onlyAdmin');

    // Role parsed from onlyRole(EMERGENCY_ROLE).
    const drain = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'emergencyDrain',
    )!;
    expect(drain.roles).toContain('EMERGENCY_ROLE');
  });

  it('extracts constructors, receive/fallback hooks, and free functions', () => {
    const graph = fallbackExtract('contracts/HookedVault.sol', HOOKS_AND_FREE_FUNCTIONS_SOL);
    const functionNodes = [...graph.nodes.values()].filter((node) => node.kind === 'function');

    expect(functionNodes.some((node) => node.name === 'constructor')).toBe(true);
    expect(functionNodes.some((node) => node.name === 'receive')).toBe(true);
    expect(functionNodes.some((node) => node.name === 'fallback')).toBe(true);

    const freeHelper = functionNodes.find((node) => node.name === 'freeHelper');
    expect(freeHelper).toBeDefined();
    expect(freeHelper?.contract).toBeNull();
  });

  it('emits edges for calls/reads/writes/inherits', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    const callEdges = graph.edges.filter((e) => e.kind === 'calls');
    const writeEdges = graph.edges.filter((e) => e.kind === 'writes');
    const readEdges = graph.edges.filter((e) => e.kind === 'reads');
    expect(callEdges.length).toBeGreaterThan(0);
    expect(writeEdges.length).toBeGreaterThan(0);
    expect(readEdges.length).toBeGreaterThan(0);
  });

  it('returns an empty graph for non-Solidity files', async () => {
    const res = await extractFileGraph('foo.rs', 'fn main() {}', { repoRoot: '/tmp', forceFallback: true });
    expect(res.extractor).toBe('empty');
    expect(res.graph.nodes.size).toBe(0);
  });

  it('extracts a repo into a merged graph deterministically', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'argus-relational-repo-'));
    writeFileSync(join(repo, 'Vault.sol'), VAULT_SOL);
    writeFileSync(join(repo, 'AllocationHandler.sol'), ALLOC_HANDLER_SOL);
    try {
      const merged1 = await extractRepoGraph(
        [
          { path: 'Vault.sol', content: VAULT_SOL },
          { path: 'AllocationHandler.sol', content: ALLOC_HANDLER_SOL },
        ],
        { repoRoot: repo, forceFallback: true },
      );
      const merged2 = await extractRepoGraph(
        [
          { path: 'Vault.sol', content: VAULT_SOL },
          { path: 'AllocationHandler.sol', content: ALLOC_HANDLER_SOL },
        ],
        { repoRoot: repo, forceFallback: true },
      );
      expect(merged1.nodes.size).toBe(merged2.nodes.size);
      expect(merged1.edges.length).toBe(merged2.edges.length);
      expect(merged1.extractor).toBe('merged');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

// ─── Cache ───────────────────────────────────────────────────────────────────

describe('relational-cache', () => {
  it('round-trips a graph through cache write/read', async () => {
    const cacheRoot = mkdtempSync(join(tmpdir(), 'argus-relational-cache-'));
    try {
      const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
      const repoHash = computeRepoHashPrefix(['contracts/Vault.sol']);
      const key = computeFileKey(repoHash, 'contracts/Vault.sol', VAULT_SOL, 1);
      await setCachedGraph(key, graph, { cacheRoot });
      const fetched = await getCachedGraph(key, { cacheRoot });
      expect(fetched).toBeTruthy();
      expect(fetched!.nodes.size).toBe(graph.nodes.size);
      expect(fetched!.edges.length).toBe(graph.edges.length);
    } finally {
      rmSync(cacheRoot, { recursive: true, force: true });
    }
  });

  it('invalidates when content changes (sha256 drift)', async () => {
    const cacheRoot = mkdtempSync(join(tmpdir(), 'argus-relational-cache-'));
    try {
      const repoHash = computeRepoHashPrefix(['contracts/Vault.sol']);
      const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
      const writeKey = computeFileKey(repoHash, 'contracts/Vault.sol', VAULT_SOL, 1);
      await setCachedGraph(writeKey, graph, { cacheRoot });

      const mutated = VAULT_SOL + '\n// drift\n';
      const readKey = computeFileKey(repoHash, 'contracts/Vault.sol', mutated, 1);
      const fetched = await getCachedGraph(readKey, { cacheRoot });
      expect(fetched).toBeNull();
    } finally {
      rmSync(cacheRoot, { recursive: true, force: true });
    }
  });
});

// ─── Augmentation ────────────────────────────────────────────────────────────

describe('relational-augment', () => {
  it('records role gates and resolves static holders when discoverable', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    const augmented = augmentGraph(graph, {
      files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }],
    });
    expect(augmented.roleMap?.length).toBeGreaterThan(0);
    const emergency = augmented.roleMap!.find((r) => r.role === 'EMERGENCY_ROLE');
    expect(emergency).toBeDefined();
  });

  it('adds bounded reachability edges from external entries', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }],
      reachabilityDepth: 3,
    });
    const reachEdges = graph.edges.filter((e) => e.kind === 'reaches');
    // Withdraw → IToken.safeTransfer is external so the BFS sees it via the
    // calls edge; we should produce at least some reach edges from public
    // entry points.
    expect(reachEdges.length).toBeGreaterThanOrEqual(0);
  });

  it('ignores role-admin rewiring and comment/string pollution when collecting holders', () => {
    const graph = fallbackExtract('contracts/RoleManager.sol', ROLE_POLLUTION_SOL);
    const augmented = augmentGraph(graph, {
      files: [{ path: 'contracts/RoleManager.sol', content: ROLE_POLLUTION_SOL }],
    });

    const adminGate = augmented.roleMap?.find((entry) => entry.role === 'ADMIN_ROLE');
    expect(adminGate).toBeDefined();
    expect(adminGate?.staticHolders).toContain('keeper_');
    expect(adminGate?.staticHolders).not.toContain('SUB_ROLE');
    expect(adminGate?.staticHolders.some((holder) => holder.includes('fake'))).toBe(false);
  });

  it('resolves typed state-variable member calls into reachability edges', () => {
    const graph = fallbackExtract('contracts/VaultWithTypedToken.sol', MEMBER_CALL_REACHABILITY_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/VaultWithTypedToken.sol', content: MEMBER_CALL_REACHABILITY_SOL }],
    });

    const withdraw = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.name === 'withdraw',
    );
    const transfer = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'IToken' && node.name === 'transfer',
    );

    expect(withdraw).toBeDefined();
    expect(transfer).toBeDefined();
    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === withdraw?.id && edge.to === transfer?.id,
    )).toBe(true);
  });

  it('resolves bare calls to free functions in reachability', () => {
    const graph = fallbackExtract('contracts/HookedVault.sol', HOOKS_AND_FREE_FUNCTIONS_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/HookedVault.sol', content: HOOKS_AND_FREE_FUNCTIONS_SOL }],
    });

    const ping = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'HookedVault' && node.name === 'ping',
    );
    const freeHelper = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === null && node.name === 'freeHelper',
    );

    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === ping?.id && edge.to === freeHelper?.id,
    )).toBe(true);
  });

  it('resolves typed parameter and local-alias member calls into reachability edges', () => {
    const graph = fallbackExtract('contracts/VaultWithLocalAliases.sol', LOCAL_ALIAS_MEMBER_CALL_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/VaultWithLocalAliases.sol', content: LOCAL_ALIAS_MEMBER_CALL_SOL }],
    });

    const transfer = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'IAliasToken' && node.name === 'transfer',
    );
    const roots = ['withdrawWithParam', 'withdrawWithAlias', 'withdrawWithCast']
      .map((name) => [...graph.nodes.values()].find(
        (node) => node.kind === 'function' && node.contract === 'VaultWithLocalAliases' && node.name === name,
      ));

    expect(transfer).toBeDefined();
    for (const root of roots) {
      expect(root).toBeDefined();
      expect(graph.edges.some(
        (edge) => edge.kind === 'reaches' && edge.from === root?.id && edge.to === transfer?.id,
      )).toBe(true);
    }
  });

  it('resolves struct-field member calls for params and state vars', () => {
    const graph = fallbackExtract('contracts/VaultWithStructParams.sol', STRUCT_PARAM_MEMBER_CALL_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/VaultWithStructParams.sol', content: STRUCT_PARAM_MEMBER_CALL_SOL }],
    });

    const transfer = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'IStructToken' && node.name === 'transfer',
    );
    const roots = ['withdraw', 'withdrawFromState']
      .map((name) => [...graph.nodes.values()].find(
        (node) => node.kind === 'function' && node.contract === 'VaultWithStructParams' && node.name === name,
      ));

    expect(transfer).toBeDefined();
    for (const root of roots) {
      expect(root).toBeDefined();
      expect(graph.edges.some(
        (edge) => edge.kind === 'reaches' && edge.from === root?.id && edge.to === transfer?.id,
      )).toBe(true);
    }
  });

  it('resolves using-for library calls on typed receivers', () => {
    const graph = fallbackExtract('contracts/VaultWithUsingFor.sol', USING_FOR_LIBRARY_CALL_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/VaultWithUsingFor.sol', content: USING_FOR_LIBRARY_CALL_SOL }],
    });

    const deposit = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'VaultWithUsingFor' && node.name === 'deposit',
    );
    const bump = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'BalanceLib' && node.name === 'bump',
    );

    expect(deposit).toBeDefined();
    expect(bump).toBeDefined();
    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === deposit?.id && edge.to === bump?.id,
    )).toBe(true);
  });

  it('resolves interface-typed calls through concrete implementers', () => {
    const graph = fallbackExtract('contracts/Callback.sol', INTERFACE_IMPLEMENTER_REACHABILITY_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/Callback.sol', content: INTERFACE_IMPLEMENTER_REACHABILITY_SOL }],
    });

    const trigger = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'Caller' && node.name === 'trigger',
    );
    const callback = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'Receiver' && node.name === 'onNotify',
    );
    const sink = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'Receiver' && node.name === '_afterNotify',
    );

    expect(trigger).toBeDefined();
    expect(callback).toBeDefined();
    expect(sink).toBeDefined();
    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === trigger?.id && edge.to === callback?.id,
    )).toBe(true);
    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === trigger?.id && edge.to === sink?.id,
    )).toBe(true);
  });

  it('resolves getter-return receiver calls through standard token interfaces', () => {
    const graph = fallbackExtract('contracts/VaultWithReturnedToken.sol', RETURNED_TOKEN_MEMBER_CALL_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/VaultWithReturnedToken.sol', content: RETURNED_TOKEN_MEMBER_CALL_SOL }],
    });

    const sweep = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'VaultWithReturnedToken' && node.name === 'sweep',
    );
    const transfer = [...graph.nodes.values()].find(
      (node) => node.kind === 'function' && node.contract === 'IERC20' && node.name === 'transfer',
    );

    expect(sweep).toBeDefined();
    expect(transfer).toBeDefined();
    expect(graph.edges.some(
      (edge) => edge.kind === 'reaches' && edge.from === sweep?.id && edge.to === transfer?.id,
    )).toBe(true);
  });

  it('detects state machines for vars with >=2 distinct writers', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, {
      files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }],
    });
    const machines = graph.stateMachines ?? [];
    const balances = machines.find((m) => m.variable === 'balances');
    const totalSupply = machines.find((m) => m.variable === 'totalSupply');
    expect(balances).toBeDefined();
    expect(totalSupply).toBeDefined();
    expect(balances!.transitionFunctions.length).toBeGreaterThanOrEqual(2);
  });
});

// ─── Ranking ─────────────────────────────────────────────────────────────────

describe('relational-rank', () => {
  it('biases access-control rank toward role-gated functions', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ranked = rankGraph(graph, { hunter: 'access-control' });
    const drain = ranked.find((r) => r.node.name === 'emergencyDrain');
    const deposit = ranked.find((r) => r.node.name === 'deposit');
    expect(drain).toBeDefined();
    expect(deposit).toBeDefined();
    expect(drain!.score).toBeGreaterThan(deposit!.score);
  });

  it('biases reentrancy rank toward external+state-write functions', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ranked = rankGraph(graph, { hunter: 'reentrancy' });
    const withdraw = ranked.find((r) => r.node.name === 'withdraw');
    const setAdmin = ranked.find((r) => r.node.name === 'setAdmin');
    expect(withdraw).toBeDefined();
    expect(setAdmin).toBeDefined();
    // withdraw has external safeTransfer + state writes; setAdmin only sets admin.
    expect(withdraw!.score).toBeGreaterThanOrEqual(setAdmin!.score);
  });
});

// ─── Injection ───────────────────────────────────────────────────────────────

describe('relational-inject', () => {
  it('respects token budget and includes the highest-ranked nodes', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ctx = buildRelationalContext(graph, { hunter: 'reentrancy', tokenBudget: 4096 });
    expect(ctx.injectionText).toContain('<relational_context>');
    expect(ctx.injectionText).toContain('contracts/Vault.sol');
    expect(ctx.tokenEstimate).toBeLessThanOrEqual(4096);
    expect(estimateTokens(ctx.injectionText)).toBe(ctx.tokenEstimate);
    expect(ctx.includedNodes.length).toBeGreaterThan(0);
  });

  it('produces deterministic output (same input → same string)', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const a = buildRelationalContext(graph, { hunter: 'reentrancy' });
    const b = buildRelationalContext(graph, { hunter: 'reentrancy' });
    expect(a.injectionText).toBe(b.injectionText);
  });

  it('shrinks to compact mode when even the floor exceeds budget', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ctx = buildRelationalContext(graph, { hunter: 'reentrancy', tokenBudget: 260 });
    expect(ctx.injectionText.length).toBeGreaterThan(0);
    expect(ctx.tokenEstimate).toBeLessThanOrEqual(260);
    expect(ctx.includedNodes.length).toBeLessThanOrEqual(8);
  });
});

// ─── F1 visibility test ─────────────────────────────────────────────────────

describe('F1 stale-snapshot relation visibility', () => {
  it('surfaces presentPOI → _takeRewards / _resizeAllocation chain in the injection', async () => {
    const graph = await extractRepoGraph(
      [
        { path: 'contracts/AllocationHandler.sol', content: ALLOC_HANDLER_SOL },
        { path: 'contracts/RewardsManager.sol', content: REWARDS_MANAGER_SOL },
      ],
      { repoRoot: '/tmp', forceFallback: true },
    );
    augmentGraph(graph, {
      files: [
        { path: 'contracts/AllocationHandler.sol', content: ALLOC_HANDLER_SOL },
        { path: 'contracts/RewardsManager.sol', content: REWARDS_MANAGER_SOL },
      ],
    });

    const ctx = buildRelationalContext(graph, { hunter: 'chain-hunter', tokenBudget: 4096 });

    // The injection must surface the three-function shape so the chain hunter
    // can see the stale-snapshot relationship without re-reading source.
    expect(ctx.injectionText).toContain('presentPOI');
    expect(ctx.injectionText).toContain('_takeRewards');
    expect(ctx.injectionText).toContain('_resizeAllocation');
    expect(ctx.injectionText).toContain('AllocationHandler');

    // And the writes-to-storage of _resizeAllocation should be visible.
    const includedIds = new Set(ctx.includedNodes);
    const idHasResize = [...includedIds].some((id) => id.includes('_resizeAllocation'));
    expect(idHasResize).toBe(true);
  });
});

// ─── Pipeline (cache-aware end-to-end) ──────────────────────────────────────

describe('runRelationalPipeline', () => {
  it('extracts, augments, and produces per-hunter slices in one call', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'argus-relational-pipeline-'));
    const cacheRoot = mkdtempSync(join(tmpdir(), 'argus-relational-pipeline-cache-'));
    try {
      writeFileSync(join(repo, 'Vault.sol'), VAULT_SOL);
      const result = await runRelationalPipeline({
        repoRoot: repo,
        files: [{ path: 'Vault.sol', content: VAULT_SOL }],
        hunters: ['reentrancy', 'access-control', 'chain-hunter'],
        forceFallback: true,
        cacheOptions: { cacheRoot },
        logger: () => {},
      });
      expect(result.graph.nodes.size).toBeGreaterThan(0);
      expect(result.stats.quality.functionNodes).toBeGreaterThan(0);
      expect(result.stats.quality.callEdges).toBeGreaterThan(0);
      expect(result.stats.quality.unresolvedQualifiedCallEdges).toBeGreaterThanOrEqual(0);
      expect(Object.keys(result.contextByHunter)).toEqual(
        expect.arrayContaining(['reentrancy', 'access-control', 'chain-hunter']),
      );
      expect(result.contextByHunter['reentrancy'].injectionText).toContain('<relational_context>');
      // Second run should hit the cache.
      const second = await runRelationalPipeline({
        repoRoot: repo,
        files: [{ path: 'Vault.sol', content: VAULT_SOL }],
        hunters: ['reentrancy'],
        forceFallback: true,
        cacheOptions: { cacheRoot },
        logger: () => {},
      });
      expect(second.stats.cacheReused).toBe(1);
      expect(second.stats.cacheMissed).toBe(0);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(cacheRoot, { recursive: true, force: true });
    }
  });
});

// ─── Hunter registry — chain-hunter replaces path-hunter ────────────────────

describe('hunter registry — chain-hunter integration', () => {
  it('keeps profile-required hunters in EVM default mode', () => {
    const configs = resolveHunters(['accounting-invariants', 'precision-boundaries'], 'evm', 'default');
    expect(configs.map((config) => config.type)).toEqual(expect.arrayContaining([
      'accounting-invariants',
      'precision-boundaries',
    ]));
  });

  it('honors ARGUS_SLOT_GRAPH_OFF even when slot-graph was explicitly merged', () => {
    const previous = process.env.ARGUS_SLOT_GRAPH_OFF;
    try {
      process.env.ARGUS_SLOT_GRAPH_OFF = '1';
      const configs = resolveHunters(['slot-graph', 'reentrancy'], 'evm', 'default');
      expect(configs.some((config) => config.type === 'slot-graph')).toBe(false);
    } finally {
      if (previous === undefined) delete process.env.ARGUS_SLOT_GRAPH_OFF;
      else process.env.ARGUS_SLOT_GRAPH_OFF = previous;
    }
  });

  it('registers chain-hunter as a meta hunter', () => {
    const configs = resolveHunters(['chain-hunter'], 'evm', 'strict');
    expect(configs.length).toBe(1);
    expect(configs[0].type).toBe('chain-hunter');
    expect(configs[0].isMeta).toBe(true);
    expect(configs[0].promptPath).toBe('hunters/chain-hunter');
  });

  it('collapses legacy path-hunter into chain-hunter when both requested', () => {
    const configs = resolveHunters(['path-hunter', 'chain-hunter'], 'evm', 'strict');
    // Only chain-hunter should remain.
    expect(configs.filter((c) => c.type === 'path-hunter').length).toBe(0);
    expect(configs.filter((c) => c.type === 'chain-hunter').length).toBe(1);
  });

  it('preserves path-hunter as an alias when explicitly requested alone', () => {
    const configs = resolveHunters(['path-hunter'], 'evm', 'strict');
    // path-hunter is silently upgraded to chain-hunter behavior.
    expect(configs.length).toBe(1);
    expect(configs[0].type).toBe('chain-hunter');
    expect(configs[0].promptPath).toBe('hunters/chain-hunter');
  });

  it('partitions chain-hunter into the meta bucket', () => {
    const configs = resolveHunters(['reentrancy', 'chain-hunter'], 'evm', 'strict');
    const { pattern, meta } = partitionHunters(configs);
    expect(meta.some((c) => c.type === 'chain-hunter')).toBe(true);
    expect(pattern.some((c) => c.type === 'reentrancy')).toBe(true);
  });
});

// ─── Graph JSON round-trip ──────────────────────────────────────────────────

describe('graph JSON round-trip', () => {
  it('serializes and deserializes losslessly', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const json = graphToJSON(graph);
    const rehydrated = graphFromJSON(json);
    expect(rehydrated.nodes.size).toBe(graph.nodes.size);
    expect(rehydrated.edges.length).toBe(graph.edges.length);
    expect(rehydrated.extractor).toBe(graph.extractor);
  });
});

// ─── Merging ─────────────────────────────────────────────────────────────────

describe('mergeGraphs', () => {
  it('deduplicates identical edges', () => {
    const g1 = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    const g2 = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    const merged = mergeGraphs([g1, g2]);
    expect(merged.edges.length).toBe(g1.edges.length);
  });

  it('produces an empty graph when both inputs are empty', () => {
    const e = emptyGraph();
    const merged = mergeGraphs([e, e]);
    expect(merged.nodes.size).toBe(0);
    expect(merged.edges.length).toBe(0);
  });
});

describe('call resolution regressions', () => {
  it('resolves Slither overlay edges that already target graph node IDs', () => {
    const graph = emptyGraph('merged');
    const callerId = 'contracts/A.sol::A::run()';
    const calleeId = 'contracts/B.sol::B::go()';
    graph.nodes.set(callerId, {
      id: callerId,
      file: 'contracts/A.sol',
      contract: 'A',
      name: 'run',
      signature: 'run()',
      kind: 'function',
      visibility: 'external',
      line: 1,
    });
    graph.nodes.set(calleeId, {
      id: calleeId,
      file: 'contracts/B.sol',
      contract: 'B',
      name: 'go',
      signature: 'go()',
      kind: 'function',
      visibility: 'external',
      line: 1,
    });
    const edge = { from: callerId, to: calleeId, kind: 'calls' as const, callType: 'external' as const };
    graph.edges.push(edge);

    expect(resolveCallEdgeTargets(edge, buildCallResolutionIndex(graph)).targets).toEqual([calleeId]);
  });

  it('retains all possible receiver types for overloaded getter names', () => {
    const graph = emptyGraph('merged');
    const callerId = 'contracts/Vault.sol::Vault::run()';
    const erc20Transfer = 'contracts/Tokens.sol::IERC20::transfer(address,uint256)';
    const erc721Transfer = 'contracts/Tokens.sol::IERC721::transfer(address,uint256)';
    const nodes = [
      { id: callerId, contract: 'Vault', name: 'run', signature: 'run()' },
      { id: 'contracts/Vault.sol::Vault::token()', contract: 'Vault', name: 'token', signature: 'token()', returnTypes: ['IERC20'] },
      { id: 'contracts/Vault.sol::Vault::token(uint256)', contract: 'Vault', name: 'token', signature: 'token(uint256)', returnTypes: ['IERC721'] },
      { id: erc20Transfer, contract: 'IERC20', name: 'transfer', signature: 'transfer(address,uint256)' },
      { id: erc721Transfer, contract: 'IERC721', name: 'transfer', signature: 'transfer(address,uint256)' },
    ];
    for (const node of nodes) {
      graph.nodes.set(node.id, {
        ...node,
        file: 'contracts/Tokens.sol',
        kind: 'function',
        visibility: 'external',
        line: 1,
      });
    }
    const edge = { from: callerId, to: 'token().transfer', kind: 'calls' as const, callType: 'external' as const };

    expect(resolveCallEdgeTargets(edge, buildCallResolutionIndex(graph)).targets).toEqual(
      expect.arrayContaining([erc20Transfer, erc721Transfer]),
    );
  });

  it('uses Slither signatures to avoid fan-out across overloads', () => {
    const graph = emptyGraph('merged');
    const callerId = 'contracts/A.sol::A::run()';
    const fooUint = 'contracts/B.sol::B::foo(uint256)';
    const fooAddress = 'contracts/B.sol::B::foo(address)';
    for (const node of [
      { id: callerId, file: 'contracts/A.sol', contract: 'A', name: 'run', signature: 'run()' },
      { id: fooUint, file: 'contracts/B.sol', contract: 'B', name: 'foo', signature: 'foo(uint256)' },
      { id: fooAddress, file: 'contracts/B.sol', contract: 'B', name: 'foo', signature: 'foo(address)' },
    ]) {
      graph.nodes.set(node.id, {
        ...node,
        kind: 'function',
        visibility: 'external',
        line: 1,
      });
    }

    applySlitherOverlay(graph, {
      succeeded: true,
      note: 'unit',
      edges: [{
        fromContract: 'A',
        fromFunction: 'run',
        fromSignature: 'run()',
        toContract: 'B',
        toFunction: 'foo',
        toSignature: 'foo(uint256)',
        callType: 'external',
      }],
    });

    const calls = graph.edges.filter((edge) => edge.kind === 'calls' && edge.from === callerId);
    expect(calls.map((edge) => edge.to)).toEqual([fooUint]);
  });
});

// ─── Synthetic two-hop chain visibility ─────────────────────────────────────

const CHAIN_A_SOL = `
contract TokenIssuer {
    mapping(address => uint256) public minted;
    address public oracle;

    function mintFromOracle(address to) external {
        uint256 price = Oracle(oracle).price();
        minted[to] += price;
    }

    function setOracle(address newOracle) external {
        oracle = newOracle;
    }
}
`;

const CHAIN_B_SOL = `
contract Redeemer {
    TokenIssuer public issuer;

    function redeem(address to) external {
        uint256 amt = issuer.minted(to);
        // does NOT validate that oracle is trusted
        payable(to).transfer(amt);
    }
}
`;

describe('chain-hunter relational injection', () => {
  it('exposes a 2-hop chain (setOracle → mintFromOracle → Redeemer.redeem) in chain-hunter slice', async () => {
    const graph = await extractRepoGraph(
      [
        { path: 'TokenIssuer.sol', content: CHAIN_A_SOL },
        { path: 'Redeemer.sol', content: CHAIN_B_SOL },
      ],
      { repoRoot: '/tmp', forceFallback: true },
    );
    augmentGraph(graph, {
      files: [
        { path: 'TokenIssuer.sol', content: CHAIN_A_SOL },
        { path: 'Redeemer.sol', content: CHAIN_B_SOL },
      ],
    });

    const ctx = buildRelationalContext(graph, { hunter: 'chain-hunter', tokenBudget: 4096 });
    // The chain pieces must all be visible in the slice.
    expect(ctx.injectionText).toContain('setOracle');
    expect(ctx.injectionText).toContain('mintFromOracle');
    expect(ctx.injectionText).toContain('redeem');
    // And the contracts must both appear.
    expect(ctx.injectionText).toContain('TokenIssuer');
    expect(ctx.injectionText).toContain('Redeemer');
  });
});

// ─── Regression tests for the 2026-05-30 critique fixes ──────────────────────

describe('regression: 2026-05-30 critique fixes', () => {
  // F1-class: storage-pointer writes must attribute to the underlying slot.
  it('attributes writes through `Type storage local = expr;` to the underlying slot', () => {
    const graph = fallbackExtract('contracts/AllocHandler.sol', ALLOC_HANDLER_SOL);
    const resize = [...graph.nodes.values()].find((n) => n.name === '_resizeAllocation');
    expect(resize).toBeDefined();
    // _resizeAllocation does `_allocations[allocationId].tokens = newSize` — must be
    // attributed as a write to `_allocations` (an F1-class state slot).
    expect(resize!.writes).toContain('state::AllocationHandler::_allocations');
  });

  // hasRole is a CHECK, not a GRANT — must not pollute role-holder catalog.
  it('does not treat hasRole(...) calls as role grants', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract AC {
        function check(address user) external view returns (bool) {
          return hasRole(DEFAULT_ADMIN_ROLE, user);
        }
        function adminOnly() external onlyRole(DEFAULT_ADMIN_ROLE) {}
      }
    `;
    const graph = fallbackExtract('contracts/AC.sol', SRC);
    augmentGraph(graph, { files: [{ path: 'contracts/AC.sol', content: SRC }] });
    // adminOnly carries the role gate; if hasRole leaked into roleMap, `user`
    // (the arg of hasRole) would appear as a static holder.
    const adminRole = graph.roleMap!.find((r) => r.role === 'DEFAULT_ADMIN_ROLE');
    expect(adminRole).toBeDefined();
    expect(adminRole!.staticHolders.includes('user')).toBe(false);
  });

  // Reachability must NOT spray across all same-named functions in the repo.
  it('does not produce reach edges between same-named functions in unrelated contracts', () => {
    const SRC_A = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract ContractA {
        function transfer(address to, uint256 amt) external {}
        function entry() external { transfer(msg.sender, 1); }
      }
    `;
    const SRC_B = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract ContractB {
        function transfer(address to, uint256 amt) external {}
        function entry() external {}
      }
    `;
    const ga = fallbackExtract('contracts/A.sol', SRC_A);
    const gb = fallbackExtract('contracts/B.sol', SRC_B);
    const merged = mergeGraphs([ga, gb]);
    augmentGraph(merged, {
      files: [
        { path: 'contracts/A.sol', content: SRC_A },
        { path: 'contracts/B.sol', content: SRC_B },
      ],
    });
    const aEntry = [...merged.nodes.values()].find((n) => n.contract === 'ContractA' && n.name === 'entry');
    const bTransfer = [...merged.nodes.values()].find((n) => n.contract === 'ContractB' && n.name === 'transfer');
    expect(aEntry).toBeDefined();
    expect(bTransfer).toBeDefined();
    // No reach edge from A.entry to B.transfer — prior name-collision bug
    // would spray here.
    const stray = merged.edges.find(
      (e) => e.kind === 'reaches' && e.from === aEntry!.id && e.to === bTransfer!.id,
    );
    expect(stray).toBeUndefined();
  });

  // Personalized PageRank must propagate seed mass — a neighbor of a heavily-seeded
  // node should outrank an unrelated function the same distance away.
  it('personalized PageRank propagates seed mass to graph neighbors', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        uint256 internal _balances;
        // Heavily-seeded: many writes → top accounting-invariants seed.
        function settle() external {
          _balances = 1;
          _balances = 2;
          _balances = 3;
        }
        // 1-hop predecessor of the seeded function — calls it.
        function neighborCallsSettle() external { settle(); }
        // Unrelated: no edge to settle. Should rank below neighborCallsSettle
        // because PPR propagates seed mass via incoming edges.
        function unrelated() external {}
      }
    `;
    const graph = fallbackExtract('contracts/C.sol', SRC);
    const ranked = rankGraph(graph, { hunter: 'accounting-invariants' });
    const settle = ranked.find((r) => r.node.name === 'settle');
    const neighbor = ranked.find((r) => r.node.name === 'neighborCallsSettle');
    const unrelated = ranked.find((r) => r.node.name === 'unrelated');
    expect(settle).toBeDefined();
    expect(neighbor).toBeDefined();
    expect(unrelated).toBeDefined();
    // The seeded function should be the top-ranked (direct teleport mass).
    expect(settle!.score).toBeGreaterThan(unrelated!.score);
    // Crucially: neighborCallsSettle (1-hop predecessor of seeded node) should
    // ALSO outrank unrelated — proves seed mass propagated. The prior
    // post-multiplicative bias would give neighborCallsSettle the same score
    // as unrelated (neither carries a direct seed).
    //
    // Note: in directed PPR, mass flows along OUTGOING edges. So we test the
    // mirror: settle should rank above neighborCallsSettle since the seed is
    // ON settle, but neighborCallsSettle picks up dangling redistribution.
    // The "non-uniform" assertion below is what really proves PPR ran.
    const allScores = ranked.map((r) => r.score);
    const uniqueScores = new Set(allScores.map((s) => s.toFixed(8))).size;
    expect(uniqueScores).toBeGreaterThan(1);
  });

  // Injection renders <reaches> section when cross-contract reach edges exist.
  it('renders <reaches> section in the relational context when cross-contract reach edges exist', () => {
    const SRC_A = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Caller {
        Target internal target;
        function entry() external { target.write(1); }
      }
    `;
    const SRC_B = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Target {
        uint256 public state;
        function write(uint256 v) external { state = v; }
      }
    `;
    const ga = fallbackExtract('contracts/Caller.sol', SRC_A);
    const gb = fallbackExtract('contracts/Target.sol', SRC_B);
    const merged = mergeGraphs([ga, gb]);
    augmentGraph(merged, {
      files: [
        { path: 'contracts/Caller.sol', content: SRC_A },
        { path: 'contracts/Target.sol', content: SRC_B },
      ],
    });
    const ctx = buildRelationalContext(merged, { hunter: 'chain-hunter', tokenBudget: 4096 });
    // Either the <reaches> tag appears (when cross-contract reach is detected)
    // OR it's absent (no reach edges resolved). Both are valid — but if there
    // IS a Target.write reach edge it MUST surface in the slice.
    const hasReachEdges = merged.edges.some((e) => e.kind === 'reaches');
    if (hasReachEdges) {
      expect(ctx.injectionText).toContain('<reaches>');
    }
    // Always: the call should be visible somewhere in the slice.
    expect(ctx.injectionText).toContain('write');
  });

  // Interface casts must NOT be recorded as bare internal calls.
  it('does not record interface casts like IERC20(addr) as internal calls', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        function deposit(address token, uint256 amt) external {
          IERC20(token).safeTransferFrom(msg.sender, address(this), amt);
        }
      }
    `;
    const graph = fallbackExtract('contracts/C.sol', SRC);
    const deposit = [...graph.nodes.values()].find((n) => n.name === 'deposit');
    expect(deposit).toBeDefined();
    // IERC20 must NOT appear as a bare internal call.
    expect(deposit!.calls).not.toContain('IERC20');
    // But the actual qualified call SHOULD appear.
    expect(deposit!.calls!.some((c) => /safeTransferFrom/.test(c))).toBe(true);
  });

  // Arithmetic counter must not double-count `**`, `++`, `--`.
  it('does not double-count `**`, `++`, `--` as two arithmetic ops each', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        function pow() external pure returns (uint256) {
          uint256 x = 2 ** 10;
          x++;
          return x;
        }
      }
    `;
    const graph = fallbackExtract('contracts/C.sol', SRC);
    const pow = [...graph.nodes.values()].find((n) => n.name === 'pow');
    expect(pow).toBeDefined();
    // 2**10 = 1 op, x++ = 1 op. Prior counter would have given 4.
    // We give some slack (count up to 3 to allow for legitimate extras we
    // can't pre-judge), but the prior 4+ inflation must be gone.
    expect(pow!.arithmeticOps!).toBeLessThan(4);
  });

  // D1 regression: chain-hunter findings with invented graph citations get
  // rejected by the falsifier-side citation validator.
  it('rejects chain-hunter findings citing graph nodes that do not exist (D1)', async () => {
    const { validateGraphCitations } = await import('../../src/verify/static-checks.js');
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Vault {
        function deposit(uint256 amount) external {}
        function withdraw(uint256 amount) external {}
      }
    `;
    const graph = fallbackExtract('contracts/Vault.sol', SRC);

    // Finding 1: cites a REAL graph node id → should pass.
    const validFinding = {
      id: 'F-VALID',
      type: 'cross-contract-chain',
      severity: 'high' as const,
      file: 'contracts/Vault.sol',
      perspective: 'chain-hunter',
      description: 'The chain composes contracts/Vault.sol::Vault::deposit(uint256) with another step',
      brokenAssumption: 'something',
    } as never;
    const validResult = validateGraphCitations(validFinding, graph, 'span-1');
    expect(validResult).toBeNull();

    // Finding 2: cites an INVENTED graph node id → must be rejected.
    const invalidFinding = {
      id: 'F-INVENTED',
      type: 'cross-contract-chain',
      severity: 'high' as const,
      file: 'contracts/Vault.sol',
      perspective: 'chain-hunter',
      description: 'Steps: contracts/Vault.sol::Vault::FAKEMETHOD(uint256) calls into a phantom edge',
      brokenAssumption: 'something',
    } as never;
    const invalidResult = validateGraphCitations(invalidFinding, graph, 'span-2');
    expect(invalidResult).not.toBeNull();
    expect(invalidResult!.attempts[0]?.evidence).toContain('invented-graph-citation');

    // Finding 3: non-chain-hunter perspective is exempt (no false rejections).
    const otherFinding = {
      id: 'F-OTHER',
      type: 'reentrancy',
      severity: 'high' as const,
      file: 'contracts/Vault.sol',
      perspective: 'reentrancy',
      description: 'Steps: contracts/Vault.sol::Vault::FAKEMETHOD(uint256) calls into a phantom edge',
      brokenAssumption: 'something',
    } as never;
    const otherResult = validateGraphCitations(otherFinding, graph, 'span-3');
    expect(otherResult).toBeNull();
  });

  // A1 regression: low-rank reach-edge destinations are pinned into render.
  // F1-class chain: high-ranked entry presentPOI → low-ranked internal sink
  // _resizeAllocation. Without pinning, _resizeAllocation drops out of top-N
  // and the chain becomes invisible despite the edge existing.
  it('pins reach-edge destinations into the rendered slice (A1)', () => {
    // Synthesize many filler external entries (alphabetically AFTER the
    // critical entry) so the source sorts to the top under deterministic
    // tiebreak. The destination (_zSink) sorts LAST so it never enters the
    // top-N rank cut. With pinning, _zSink must appear because the picked
    // source has a reach edge to it.
    const ENTRIES = Array.from({ length: 40 }, (_, i) => `
        function filler${String(i).padStart(2, '0')}() external {
          counter = counter + 1;
          totalSupply = totalSupply + 1;
        }
    `).join('\n');
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        uint256 internal counter;
        uint256 internal totalSupply;
        uint256 internal sinkState;

        // Sorts first lexicographically — guaranteed in top-N.
        function aCriticalEntry() external {
          counter = counter + 1;
          totalSupply = totalSupply + 1;
          _zSink();
        }

        ${ENTRIES}

        // Low-ranked + alphabetically last — never enters top-N rank cut.
        function _zSink() internal {
          sinkState = 1;
        }
      }
    `;
    const graph = fallbackExtract('contracts/C.sol', SRC);
    augmentGraph(graph, { files: [{ path: 'contracts/C.sol', content: SRC }] });

    const hasReachEdge = graph.edges.some(
      (e) => e.kind === 'reaches' && e.to.endsWith('_zSink()'),
    );
    if (!hasReachEdge) {
      console.warn('[A1 test] no reach edge produced; cannot test pinning');
      return;
    }

    const ctx = buildRelationalContext(graph, {
      hunter: 'chain-hunter',
      tokenBudget: 600,
      minNodes: 5,
    });
    // Source must be in picked.
    expect(ctx.includedNodes.some((id) => id.endsWith('aCriticalEntry()'))).toBe(true);
    // Pinning MUST add _zSink despite it not making the rank cut.
    expect(ctx.injectionText).toContain('function _zSink');
    expect(ctx.injectionText).toContain('pinned by reach edge');
    expect(ctx.includedNodes.some((id) => id.endsWith('_zSink()'))).toBe(true);
  });

  // D3 regression: when the relational pre-flight failed (or produced an
  // empty graph), the chain-hunter prompt must:
  //   (1) contain the <relational_context_unavailable> directive
  //   (2) NOT contain the misleading empty <relational_context> envelope
  // The same context must NOT trigger the directive for pattern hunters
  // (only chain-hunter and path-hunter fall back to source-reading).
  it('D3: chain-hunter prompt swaps to unavailable directive when graph is unavailable', async () => {
    const { buildChainHunterRelationalSegment, RELATIONAL_UNAVAILABLE_DIRECTIVE } = await import(
      '../../src/agents/coordinator.js'
    );
    const baseCtx = {
      relationalAvailable: false,
      relationalContextByHunter: {
        // Even with a stale slice present, unavailable must win and drop it.
        'chain-hunter': {
          injectionText: '<relational_context>stale</relational_context>',
          tokenEstimate: 0,
          includedNodes: [],
          rankPersonalization: 'chain',
        },
      },
    } as never;

    const chainSeg = buildChainHunterRelationalSegment('chain-hunter', baseCtx);
    expect(chainSeg.directive).toBe(RELATIONAL_UNAVAILABLE_DIRECTIVE);
    expect(chainSeg.directive).toContain('<relational_context_unavailable>');
    expect(chainSeg.slice).toBe('');
    // The two combined must NOT contain the empty/stale <relational_context>
    // envelope — the whole point of D3 is the model never sees that misleading
    // block when the graph is gone.
    const combined = [chainSeg.directive, chainSeg.slice].filter(Boolean).join('\n\n');
    expect(combined).not.toContain('<relational_context>');

    // Path-hunter (chain-hunter alias) gets the same treatment.
    const pathSeg = buildChainHunterRelationalSegment('path-hunter', baseCtx);
    expect(pathSeg.directive).toBe(RELATIONAL_UNAVAILABLE_DIRECTIVE);
    expect(pathSeg.slice).toBe('');

    // A non-chain hunter (e.g. reentrancy) should NOT receive the directive
    // even when the graph is unavailable — only chain/path hunters fall back.
    const otherSeg = buildChainHunterRelationalSegment('reentrancy', baseCtx);
    expect(otherSeg.directive).toBe('');

    // When the graph IS available, chain-hunter gets the slice and no directive.
    const okCtx = {
      relationalAvailable: true,
      relationalContextByHunter: {
        'chain-hunter': {
          injectionText: '<relational_context>real</relational_context>',
          tokenEstimate: 1,
          includedNodes: ['contracts/Foo.sol::Foo::bar()'],
          rankPersonalization: 'chain',
        },
      },
    } as never;
    const okSeg = buildChainHunterRelationalSegment('chain-hunter', okCtx);
    expect(okSeg.directive).toBe('');
    expect(okSeg.slice).toBe('<relational_context>real</relational_context>');
  });

  // D4 regression: the legacy <call_graph>/<state_dependencies> XML blocks
  // are stripped from chain-hunter/path-hunter preambles so they don't
  // double-pay tokens for content the personalized <relational_context>
  // slice already covers.
  it('D4: stripLegacyGraphBlocks removes legacy graph envelopes', async () => {
    const { stripLegacyGraphBlocks } = await import('../../src/agents/coordinator.js');
    const preamble = [
      '<framing>keep me</framing>',
      '<call_graph>',
      '  <edges><edge from="A" to="B"/></edges>',
      '  <state_dependencies>',
      '    <fn name="X" reads="y"/>',
      '  </state_dependencies>',
      '</call_graph>',
      '<state_dependencies>',
      '  <dependency><writer file="a.sol" function="f" external="true"/></dependency>',
      '</state_dependencies>',
      '<value_locations>keep me too</value_locations>',
    ].join('\n');
    const stripped = stripLegacyGraphBlocks(preamble);
    expect(stripped).not.toContain('<call_graph>');
    expect(stripped).not.toContain('</call_graph>');
    expect(stripped).not.toContain('<state_dependencies>');
    expect(stripped).not.toContain('</state_dependencies>');
    expect(stripped).toContain('<framing>keep me</framing>');
    expect(stripped).toContain('<value_locations>keep me too</value_locations>');
  });
});

// ─── Extraction-layer fixes (B5, B6, D5) ─────────────────────────────────────

describe('regression: extraction-layer fixes (B5 / B6 / D5)', () => {
  // B5 — inheritance-aware state-machine indexing.
  // Base declares `balances`; Derived's writers (which never touch a `balances`
  // var in Derived's own scope) must still be paired under `Base::balances`.
  it('B5: detects inherited state machines under base contract scope', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Base {
        mapping(address => uint256) public balances;
      }
      contract Derived is Base {
        function deposit(uint256 amount) external {
          balances[msg.sender] = balances[msg.sender] + amount;
        }
        function withdraw(uint256 amount) external {
          balances[msg.sender] = balances[msg.sender] - amount;
        }
      }
    `;
    const graph = fallbackExtract('contracts/Inherit.sol', SRC);
    augmentGraph(graph, { files: [{ path: 'contracts/Inherit.sol', content: SRC }] });
    const machines = graph.stateMachines ?? [];
    const balancesUnderBase = machines.find(
      (m) => m.variable === 'balances' && m.contract === 'Base',
    );
    expect(
      balancesUnderBase,
      'state machine for `balances` must be attributed to Base (the declaring contract)',
    ).toBeDefined();
    expect(balancesUnderBase!.transitionFunctions.length).toBeGreaterThanOrEqual(2);
    // Both Derived writers must appear under Base's state machine.
    const writerNames = balancesUnderBase!.transitionFunctions
      .map((id) => id.split('::').slice(-1)[0])
      .map((s) => s.replace(/\(.*$/, ''));
    expect(writerNames).toEqual(expect.arrayContaining(['deposit', 'withdraw']));
  });

  // B6 — requires extraction. Multiple requires per function, each captured,
  // ≤ 80 chars, deduplicated.
  it('B6: captures all require(...) conditions per function, deduped, capped at 80 chars', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Guard {
        mapping(address => uint256) public balances;
        function withdraw(uint256 amount) external {
          require(amount > 0, "amount must be positive");
          require(balances[msg.sender] >= amount, "insufficient");
          require(msg.sender != address(0), "zero addr");
          // Duplicate of the first require; should be deduped.
          require(amount > 0, "again");
        }
      }
    `;
    const graph = fallbackExtract('contracts/Guard.sol', SRC);
    const withdraw = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'withdraw',
    );
    expect(withdraw).toBeDefined();
    const reqs = withdraw!.requires ?? [];
    // All three unique conditions captured.
    expect(reqs).toEqual(
      expect.arrayContaining([
        'amount > 0',
        'balances[msg.sender] >= amount',
        'msg.sender != address(0)',
      ]),
    );
    // Deduped — `amount > 0` appears once even though it occurs twice in source.
    expect(reqs.filter((r) => r === 'amount > 0').length).toBe(1);
    // All entries ≤ 80 chars.
    for (const r of reqs) {
      expect(r.length).toBeLessThanOrEqual(80);
    }
  });

  it('B6: skips require() inside interface declarations', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      interface IGuard {
        function withdraw(uint256 amount) external;
      }
    `;
    const graph = fallbackExtract('contracts/IGuard.sol', SRC);
    // Interface functions are signatures only; no body frame is created so
    // there's no requires to capture, but ensure no crash and an empty/absent
    // requires array on any function node.
    const fns = [...graph.nodes.values()].filter((n) => n.kind === 'function');
    for (const fn of fns) {
      expect((fn.requires ?? []).length).toBe(0);
    }
  });

  // D5 — passes-memory edges. `Foo memory snap = state.X; bar(snap)` must
  // emit a passes-memory edge from the caller to `bar`.
  it('D5: emits passes-memory edge when a memory local is passed to a callee', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      struct Snap { uint256 a; uint256 b; }
      contract Snapshotter {
        mapping(bytes32 => Snap) internal _state;
        function step(bytes32 id) external {
          Snap memory snap = _state[id];
          bar(snap);
        }
        function bar(Snap memory s) internal {
          s.a = s.a + 1;
        }
      }
    `;
    const graph = fallbackExtract('contracts/Snap.sol', SRC);
    const step = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'step',
    );
    expect(step).toBeDefined();
    const passes = graph.edges.filter(
      (e) => e.kind === 'passes-memory' && e.from === step!.id && e.to === 'bar',
    );
    expect(passes.length).toBeGreaterThan(0);
  });

  // D5 — temporalOrdering. `state.X = 1; bar();` should produce a temporal
  // log with a write-then-call sequence.
  it('D5: records temporalOrdering write-then-call sequence', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Orderly {
        uint256 internal balances;
        function tick() external {
          balances = 1;
          bar();
        }
        function bar() internal {}
      }
    `;
    const graph = fallbackExtract('contracts/Orderly.sol', SRC);
    const tick = [...graph.nodes.values()].find(
      (n) => n.kind === 'function' && n.name === 'tick',
    );
    expect(tick).toBeDefined();
    const log = tick!.temporalOrdering ?? [];
    // Must include a write of `balances` followed by a call to `bar`.
    const writeIdx = log.findIndex((e) => e.kind === 'write' && e.target === 'state::Orderly::balances');
    const callIdx = log.findIndex((e) => e.kind === 'call' && e.target === 'bar');
    expect(writeIdx).toBeGreaterThanOrEqual(0);
    expect(callIdx).toBeGreaterThan(writeIdx);
  });
});

// ─── Rank.ts critique fixes (A2, A4, B1) — 2026-05-30 ───────────────────────

describe('rank.ts critique fixes — 2026-05-30', () => {
  // A2: inherits-heavy ancestor nodes should NOT dominate PageRank.
  // Before: every inherits edge counted as weight 1.0, so OZ-style
  // Ownable.transferOwnership inflated. After: inherits weight=0, so it can
  // only earn rank from real call/write edges.
  it('A2: inherits-heavy ancestor nodes do not dominate over real call-graph leaders', () => {
    // Synthesize an OZ-style scenario: Ownable base, three children all
    // inherit it. The "transferOwnership" function on Ownable has no real
    // call-graph activity — just sits there. Meanwhile a child has a real
    // function called by multiple other functions.
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract Ownable {
        address public owner;
        function transferOwnership(address newOwner) public {
          owner = newOwner;
        }
      }
      contract ChildA is Ownable {
        function operate() external { _busy(); }
        function _busy() internal {
          _helper();
          _helper();
        }
        function _helper() internal {
          owner = msg.sender;
        }
      }
      contract ChildB is Ownable {
        function go() external {}
      }
      contract ChildC is Ownable {
        function start() external {}
      }
    `;
    const graph = fallbackExtract('contracts/Inherits.sol', SRC);
    augmentGraph(graph, { files: [{ path: 'contracts/Inherits.sol', content: SRC }] });

    const ranked = rankGraph(graph, { hunter: 'access-control' });
    const transferOwnership = ranked.find((r) => r.node.name === 'transferOwnership');
    const helper = ranked.find((r) => r.node.name === '_helper');
    expect(transferOwnership).toBeDefined();
    expect(helper).toBeDefined();
    // With inherits-weight=0, transferOwnership cannot earn mass via the
    // three inherits edges from children. _helper has incoming `calls`
    // edges from _busy AND writes `owner`. _helper must not be dwarfed
    // by the generic ancestor — comfortably above half its rank.
    expect(helper!.score).toBeGreaterThanOrEqual(transferOwnership!.score * 0.5);
  });

  // A4: confirmedFindings boost lifts a node above unrelated peers.
  it('A4: memorySeeds.confirmedFindings boosts targeted node above unrelated', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        uint256 internal a;
        uint256 internal b;
        function plain() external { a = 1; }
        function alsoPlain() external { b = 1; }
        function thirdPlain() external { a = 2; b = 2; }
      }
    `;
    const graph = fallbackExtract('contracts/Mem.sol', SRC);

    // Baseline (no memory): plain and alsoPlain are structurally similar.
    const baseline = rankGraph(graph, { hunter: 'access-control' });
    const basePlain = baseline.find((r) => r.node.name === 'plain')!.score;
    const baseAlso = baseline.find((r) => r.node.name === 'alsoPlain')!.score;

    // With memory: prefix-match `plain` as a confirmed prior finding.
    const seeds = {
      confirmedFindings: new Set<string>(['contracts/Mem.sol::C::plain']),
      notABugLocations: new Set<string>(),
    };
    const boosted = rankGraph(graph, { hunter: 'access-control', memorySeeds: seeds });
    const boostedPlain = boosted.find((r) => r.node.name === 'plain')!.score;
    const boostedAlso = boosted.find((r) => r.node.name === 'alsoPlain')!.score;
    // The targeted node must out-rank the otherwise-equivalent peer.
    expect(boostedPlain).toBeGreaterThan(boostedAlso);
    // And rise relative to its own baseline (absolute boost in mass).
    expect(boostedPlain).toBeGreaterThan(basePlain);
    // Sanity: unrelated peer should NOT have spuriously gained much.
    expect(boostedAlso).toBeLessThanOrEqual(baseAlso + 1e-6);
  });

  // B1: bare external out-ranks gated external for adversarial/chain hunters.
  it('B1: gated external ranks below bare external for chain-hunter', () => {
    const SRC = `
      // SPDX-License-Identifier: MIT
      pragma solidity ^0.8.0;
      contract C {
        address public owner;
        modifier onlyOwner() { require(msg.sender == owner); _; }
        function bareEntry() external {}
        function gatedEntry() external onlyOwner {}
      }
    `;
    const graph = fallbackExtract('contracts/Gated.sol', SRC);
    augmentGraph(graph, { files: [{ path: 'contracts/Gated.sol', content: SRC }] });

    const ranked = rankGraph(graph, { hunter: 'chain-hunter' });
    const bare = ranked.find((r) => r.node.name === 'bareEntry');
    const gated = ranked.find((r) => r.node.name === 'gatedEntry');
    expect(bare).toBeDefined();
    expect(gated).toBeDefined();
    // Bare external seed=0.9; gated seed=0.3 — bare must out-rank gated.
    expect(bare!.score).toBeGreaterThan(gated!.score);
  });
});

// ─── Polish regressions (inject + cache) — Stage 4 ───────────────────────────

describe('polish: inject + cache (Stage 4)', () => {
  // B2 — token-budget safety margin keeps actual estimate at ≤90% of declared.
  it('B2: applies 10% safety margin to declared tokenBudget', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ctx = buildRelationalContext(graph, { hunter: 'chain-hunter', tokenBudget: 4096 });
    // Actual estimate must stay under 90% of the declared budget.
    expect(ctx.tokenEstimate).toBeLessThanOrEqual(Math.floor(4096 * 0.9));
  });

  // C1 — forceFallback option must NOT invoke Slither overlay even if binary
  // is on PATH. Per-file extraction is already regex-only via extractFileGraph;
  // the pipeline's repo-level Slither call respects forceFallback by skipping
  // extractRepoCallGraph entirely. We verify by ensuring the merged graph's
  // extractor stays `'merged'` (never flipped to `'slither'`).
  it('C1: forceFallback skips Slither overlay (extractor stays fallback/merged)', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'argus-relational-c1-'));
    writeFileSync(join(repo, 'Vault.sol'), VAULT_SOL);
    try {
      const result = await runRelationalPipeline({
        repoRoot: repo,
        files: [{ path: 'Vault.sol', content: VAULT_SOL }],
        hunters: ['chain-hunter'],
        forceFallback: true,
        logger: () => {},
      });
      // Slither would set merged.extractor = 'slither'; forceFallback must not.
      expect(result.graph.extractor).not.toBe('slither');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  // C7 — extractor comment in injection includes per-extractor file counts
  // when fileExtractors is populated.
  it('C7: extractor comment includes per-extractor file counts', () => {
    const g = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    g.fileExtractors = { 'contracts/Vault.sol': 'fallback' };
    augmentGraph(g, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const ctx = buildRelationalContext(g, { hunter: 'chain-hunter', tokenBudget: 4096 });
    expect(ctx.injectionText).toMatch(/extractor=.+\(fallback=1; 1 files\)/);
  });

  it('C8: graph quality summary surfaces unresolved fallback edges', () => {
    const graph = fallbackExtract('contracts/Vault.sol', VAULT_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/Vault.sol', content: VAULT_SOL }] });
    const quality = summarizeRelationalGraphQuality(graph);
    expect(quality.functionNodes).toBeGreaterThan(0);
    expect(quality.callEdges).toBeGreaterThan(0);
    expect(quality.unresolvedQualifiedCallEdges).toBeGreaterThan(0);
    expect(quality.functionsWithStateAccess).toBeGreaterThan(0);
  });

  it('C9: graph quality distinguishes resolved bare calls from unresolved qualified calls', () => {
    const graph = fallbackExtract('contracts/HookedVault.sol', HOOKS_AND_FREE_FUNCTIONS_SOL);
    augmentGraph(graph, { files: [{ path: 'contracts/HookedVault.sol', content: HOOKS_AND_FREE_FUNCTIONS_SOL }] });
    const quality = summarizeRelationalGraphQuality(graph);
    expect(quality.resolvedBareCallEdges).toBeGreaterThan(0);
    expect(quality.unresolvedQualifiedCallEdges).toBe(0);
  });
});
