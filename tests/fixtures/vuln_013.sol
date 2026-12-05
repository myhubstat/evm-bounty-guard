// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) { return keccak256("x"); } }
