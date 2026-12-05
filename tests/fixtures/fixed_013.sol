// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { address pool; function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) { require(msg.sender == pool, "pool"); require(initiator == address(this), "initiator"); return keccak256("x"); } }
