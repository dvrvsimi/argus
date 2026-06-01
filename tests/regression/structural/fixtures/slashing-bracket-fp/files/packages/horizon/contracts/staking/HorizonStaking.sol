// SPDX-License-Identifier: GPL-2.0-or-later
pragma solidity ^0.8.27;

/**
 * @title HorizonStaking (fixture stub)
 * @notice Trimmed fixture for the slashing-bracket FP. The slashing
 * surface itself is irrelevant to the gate sequence here — what
 * matters is that a candidate citing `slash` AND framing it as
 * Critical fund-loss triggers the typed rule
 * `graph-slashing-excluded-from-critical-bracket`.
 */
contract HorizonStaking {
    uint256 public constant MIN_DELEGATION = 1e18;

    function slash(address provider, uint256 tokens, uint256 verifierTokens) external {
        // stub
        provider; tokens; verifierTokens;
    }
}
