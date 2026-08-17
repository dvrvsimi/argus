/**
 * Foundry test harness templates for PoC generation (Feature 5).
 *
 * V1: Two templates — generic (minimal fork setup, LLM fills everything)
 * and reentrancy (specialized callback structure).
 *
 * Design decisions:
 *   - TypeScript template literals, not Handlebars (no new dependency)
 *   - Templates provide fork setup + assertion skeleton
 *   - LLM fills exploit logic only (ReX model: reduce harness error category)
 *   - Contracts referenced by address (user-provided or deployment map)
 *   - The fork RPC endpoint is ALWAYS the `mainnet` foundry.toml alias
 *     (resolved from the RPC_URL env var); the raw URL must never appear in
 *     generated source — it flows into LLM prompts, disk artifacts, and
 *     reports (roadmap §3.2).
 */

// ─── Types ──────────────────────────────────────────────────────────────────

export interface ContractRef {
  /** Human-readable name (e.g., "vault", "token", "oracle") */
  name: string;
  /** Deployed address on the forked chain */
  address: string;
  /** Interface / contract type name for casting (e.g., "IVault") */
  interfaceName?: string;
}

export interface TokenRef {
  /** Token symbol (e.g., "USDC") */
  symbol: string;
  /** Token contract address */
  address: string;
  /** Contract name for import (e.g., "IERC20") */
  interfaceName: string;
}

export interface TemplateParams {
  /** Block number to fork at */
  blockNumber: number;
  /** Chain ID (for logging/assertions) */
  chainId: number;
  /** Contracts involved in the exploit */
  contracts: ContractRef[];
  /** Tokens to track balance deltas for */
  tokens: TokenRef[];
  /** Entry point function signature from exploit path */
  entryPoint: string;
  /** Sink operation from exploit path */
  sinkOperation: string;
  /** Full exploit path data flow (serialized for LLM context) */
  exploitPathSummary: string;
  /** Economic model summary (capital, expected profit) — for LLM guidance */
  economicContext: string;
  /** Vulnerability type (for template selection and LLM guidance) */
  vulnType: string;
}

// ─── Escape helper ──────────────────────────────────────────────────────────

function solidityComment(s: string): string {
  // Strip newlines and limit length for inline comments
  return s.replace(/\n/g, ' ').replace(/\*\//g, '* /').slice(0, 200);
}

// ─── Fork setup ─────────────────────────────────────────────────────────────

/**
 * foundry.toml `[rpc_endpoints]` alias the generated tests fork from. The
 * alias resolves `${RPC_URL}` from the fork subprocess environment, so the
 * raw RPC URL (a credential) never enters generated Solidity, LLM prompts,
 * PoCResult artifacts, or reports (roadmap §3.2).
 */
export const FORK_RPC_ALIAS = 'mainnet';

function forkSetupLines(blockNumber: number, chainId: number): string {
  return `// Fork endpoint: "${FORK_RPC_ALIAS}" alias → foundry.toml [rpc_endpoints] → \${RPC_URL} env.
        // The raw RPC URL is a credential and must never be written into this file.
        vm.createSelectFork("${FORK_RPC_ALIAS}", ${blockNumber});
        require(block.chainid == ${chainId}, "RPC chain != --chain-id"); // [CORR-6] make the required chainId load-bearing`;
}

// ─── Generic Template ───────────────────────────────────────────────────────

/**
 * Minimal fork test template. Provides:
 *   - Fork setup at specified block
 *   - Contract references with casts
 *   - Balance tracking before/after
 *   - Marked section for LLM exploit logic
 *
 * This handles the 33% "Foundry harness error" category from ReX:
 * the LLM never writes setUp() or assertion boilerplate.
 */
export function genericTemplate(params: TemplateParams): string {
  const contractDecls = params.contracts.map(c => {
    const iface = c.interfaceName || 'address';
    if (iface === 'address') {
      return `    address public ${c.name} = ${c.address};`;
    }
    return `    ${iface} public ${c.name} = ${iface}(${c.address});`;
  }).join('\n');

  const balanceBefore = params.tokens.map(t =>
    `        uint256 ${t.symbol}_before = IERC20(${t.address}).balanceOf(address(this));`
  ).join('\n');

  const balanceAfter = params.tokens.map(t =>
    `        uint256 ${t.symbol}_after = IERC20(${t.address}).balanceOf(address(this));`
  ).join('\n');

  const balanceLog = params.tokens.map(t =>
    `        emit log_named_int("${t.symbol} delta", int256(${t.symbol}_after) - int256(${t.symbol}_before));`
  ).join('\n');

  return `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
    function decimals() external view returns (uint8);
}

contract ExploitTest is Test {
    // ─── Contract References ─────────────────────────────────
${contractDecls}

    function setUp() public {
        ${forkSetupLines(params.blockNumber, params.chainId)}
    }

    function test_exploit() public {
        // ─── Record initial state ────────────────────────────
${balanceBefore}

        // ══════════════════════════════════════════════════════
        // EXPLOIT LOGIC — FILL THIS SECTION
        //
        // Vulnerability type: ${solidityComment(params.vulnType)}
        // Entry point: ${solidityComment(params.entryPoint)}
        // Sink: ${solidityComment(params.sinkOperation)}
        //
        // Exploit path:
        // ${solidityComment(params.exploitPathSummary)}
        //
        // Economic context:
        // ${solidityComment(params.economicContext)}
        //
        // CONSTRAINTS:
        // - Do NOT modify setUp() or balance tracking
        // - Use vm.prank()/vm.startPrank() for caller impersonation
        // - Use deal() to set token balances if flash loan simulation needed
        // - All exploit logic must be ATOMIC (single test function)
        // ══════════════════════════════════════════════════════

        // YOUR EXPLOIT CODE HERE

        // ══════════════════════════════════════════════════════

        // ─── Verify the broken invariant ─────────────────────
${balanceAfter}
${balanceLog}

        // Add at least one explicit forge-std assertion that proves the
        // claimed unauthorized state change, loss, freeze, or invariant
        // violation. A test that merely executes without reverting is not a
        // vulnerability proof.
        // YOUR EXPLOIT ASSERTION HERE
    }

    // Helper: receive ETH
    receive() external payable {}
}
`;
}

// ─── Reentrancy Template ────────────────────────────────────────────────────

/**
 * Specialized for reentrancy exploits. Adds:
 *   - Attacker contract with callback hooks (receive, fallback, onERC721Received, etc.)
 *   - Re-entrance counter and depth control
 *   - Callback logic placeholder for LLM
 *
 * This template exists because reentrancy PoCs have a consistent structure
 * (attacker contract + callback) that the generic template doesn't capture.
 */
export function reentrancyTemplate(params: TemplateParams): string {
  const contractDecls = params.contracts.map(c => {
    const iface = c.interfaceName || 'address';
    if (iface === 'address') {
      return `    address public ${c.name} = ${c.address};`;
    }
    return `    ${iface} public ${c.name} = ${iface}(${c.address});`;
  }).join('\n');

  const balanceBefore = params.tokens.map(t =>
    `        uint256 ${t.symbol}_before = IERC20(${t.address}).balanceOf(address(attacker));`
  ).join('\n');

  const balanceAfter = params.tokens.map(t =>
    `        uint256 ${t.symbol}_after = IERC20(${t.address}).balanceOf(address(attacker));`
  ).join('\n');

  const balanceLog = params.tokens.map(t =>
    `        emit log_named_int("${t.symbol} delta", int256(${t.symbol}_after) - int256(${t.symbol}_before));`
  ).join('\n');

  return `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
    function decimals() external view returns (uint8);
}

// ─── Attacker Contract ──────────────────────────────────────
// The attacker deploys this contract, which re-enters the target
// during a callback (ETH receive, ERC-721/1155 hook, flash loan callback, etc.)

contract Attacker {
${contractDecls}

    uint256 public reentryCount;
    uint256 public maxReentries;

    constructor(uint256 _maxReentries) {
        maxReentries = _maxReentries;
    }

    // ══════════════════════════════════════════════════════
    // INITIAL TRIGGER — called by the test to start the attack
    // ══════════════════════════════════════════════════════
    function attack() external {
        reentryCount = 0;
        // YOUR INITIAL CALL HERE (e.g., target.withdraw(amount))
    }

    // ══════════════════════════════════════════════════════
    // CALLBACK HOOKS — fill the one(s) that the target triggers
    //
    // Vulnerability type: ${solidityComment(params.vulnType)}
    // Sink: ${solidityComment(params.sinkOperation)}
    // ══════════════════════════════════════════════════════

    receive() external payable {
        if (reentryCount < maxReentries) {
            reentryCount++;
            // YOUR REENTRANT CALL HERE
        }
    }

    fallback() external payable {
        if (reentryCount < maxReentries) {
            reentryCount++;
            // YOUR REENTRANT CALL HERE
        }
    }

    // ERC-721 callback
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4) {
        if (reentryCount < maxReentries) {
            reentryCount++;
            // YOUR REENTRANT CALL HERE
        }
        return this.onERC721Received.selector;
    }

    // ERC-1155 callbacks
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external returns (bytes4) {
        if (reentryCount < maxReentries) {
            reentryCount++;
            // YOUR REENTRANT CALL HERE
        }
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata) external returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }
}

// ─── Test Contract ──────────────────────────────────────────

contract ReentrancyExploitTest is Test {
    Attacker public attacker;

${contractDecls}

    function setUp() public {
        ${forkSetupLines(params.blockNumber, params.chainId)}

        // Deploy attacker contract
        // Max reentries — adjust based on gas limit / exploit requirements
        attacker = new Attacker(3);

        // ══════════════════════════════════════════════════
        // SETUP: fund attacker, approve tokens, etc.
        //
        // Entry point: ${solidityComment(params.entryPoint)}
        // Exploit path: ${solidityComment(params.exploitPathSummary)}
        // Economic context: ${solidityComment(params.economicContext)}
        //
        // Use deal() to give the attacker initial funds if needed:
        //   deal(address(token), address(attacker), initialAmount);
        // ══════════════════════════════════════════════════
    }

    function test_reentrancy_exploit() public {
        // ─── Record initial state ────────────────────────
${balanceBefore}
        uint256 reentriesBefore = attacker.reentryCount();

        // ─── Execute attack ──────────────────────────────
        attacker.attack();

        // ─── Verify profit ───────────────────────────────
${balanceAfter}
${balanceLog}
        uint256 reentriesAfter = attacker.reentryCount();
        assertGt(reentriesAfter, reentriesBefore, "No reentries occurred");
    }

    receive() external payable {}
}
`;
}

// ─── Template Selection ─────────────────────────────────────────────────────

/**
 * Select the appropriate template based on vulnerability type.
 * V1: only reentrancy and generic. Returns the template function.
 */
export function selectTemplate(vulnType: string): typeof genericTemplate {
  const reentrancyTypes = [
    'reentrancy',
    'cross-function-reentrancy',
    'read-only-reentrancy',
  ];

  if (reentrancyTypes.some(t => vulnType.toLowerCase().includes(t))) {
    return reentrancyTemplate;
  }

  return genericTemplate;
}
