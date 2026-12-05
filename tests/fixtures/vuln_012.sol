// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { bytes32 public immutable DOMAIN_SEPARATOR; constructor(bytes32 d) { DOMAIN_SEPARATOR = d; } }
