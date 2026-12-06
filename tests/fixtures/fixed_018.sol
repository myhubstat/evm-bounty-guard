// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    address public immutable implementation;
    uint256 public totalDeposits;

    constructor(address impl) {
        implementation = impl;
    }

    // Target is fixed at deploy time, never caller-supplied.
    function execute(bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = implementation.delegatecall(data);
        require(ok, "delegatecall failed");
        return ret;
    }

    // Caller-supplied target pinned to the trusted implementation.
    function executeChecked(address target, bytes calldata data) external returns (bytes memory) {
        require(target == implementation, "untrusted target");
        (bool ok, bytes memory ret) = target.delegatecall(data);
        require(ok, "delegatecall failed");
        return ret;
    }
}
