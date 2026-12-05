// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function domainSeparator() public view returns (bytes32) { return keccak256(abi.encode(uint256(keccak256("EIP712Domain(string name)")), block.chainid, address(this))); } }
