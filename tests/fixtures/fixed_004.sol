// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { bytes32 public poolInitCodeHash; function setHash(bytes32 h) external { poolInitCodeHash = h; } }
