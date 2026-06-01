// SPDX-License-Identifier: GPL-2.0-or-later
pragma solidity ^0.8.27;

import { Managed } from "../governance/Managed.sol";

/**
 * @title ServiceRegistry
 * @notice Fixture-only minimal reproduction. The real contract inherits
 * from Managed, which inherits from GraphUpgradeable; the re-init guard
 * is the `onlyImpl` modifier (require(msg.sender == _implementation())).
 * Hunters routinely flag this contract as "missing OZ initializer
 * modifier", but the project standard re-init pattern is `onlyImpl`,
 * not OZ Initializable. The typed rule
 * `graph-managed-onlyimpl-reinit-equivalent` supplies the cleaner
 * killReason.
 */
contract ServiceRegistry is Managed {
    mapping(address => string) public services;

    function initialize(address _controller) external onlyImpl {
        Managed._initialize(_controller);
    }

    function register(string calldata url) external {
        services[msg.sender] = url;
    }
}
