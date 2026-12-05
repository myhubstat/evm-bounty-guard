// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function leaf(address account, uint256 amount) external pure returns (bytes32) { return keccak256(bytes.concat(keccak256(abi.encodePacked(account, amount)))); } }
