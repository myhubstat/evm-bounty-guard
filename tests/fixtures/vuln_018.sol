// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    address public owner;
    uint256 public totalDeposits;

    // Caller picks the delegatecall target: its code executes against
    // this contract's storage and balance.
    function execute(address target, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = target.delegatecall(data);
        require(ok, "delegatecall failed");
        return ret;
    }
}
