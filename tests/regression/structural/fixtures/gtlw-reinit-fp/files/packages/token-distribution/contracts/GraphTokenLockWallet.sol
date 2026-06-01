// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import { GraphTokenLock } from "./GraphTokenLock.sol";

/**
 * @title GraphTokenLockWallet
 * @notice Minimal fixture-only reproduction of the wallet wrapper. The
 * real wallet inherits from GraphTokenLock which contains the
 * `require(!isInitialized)` re-init guard at line 111. The source-read
 * gate's `missing-initializer-guard` classifier should NOT fire against
 * THIS file because the wallet does not carry the guard locally — the
 * inherited base does. The typed-rule
 * `graph-gtlw-isinitialized-base-guard` matches via file pattern +
 * keywords and downgrades the finding to needs-context with a clean
 * killReason citing the base contract.
 */
contract GraphTokenLockWallet is GraphTokenLock {
    function initialize(
        address _owner,
        address _beneficiary,
        uint256 _managedAmount
    ) external {
        _initialize(_owner, _beneficiary, _managedAmount);
    }

    function pullTokens() external {
        // intentionally trivial — fixture stub
    }
}
