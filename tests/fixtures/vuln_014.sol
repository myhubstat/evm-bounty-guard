// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function q(bytes memory retdata) external pure returns (uint256) { require(retdata.length >= 32, "short"); return abi.decode(retdata, (uint256)); } }
