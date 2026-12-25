// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// nonce/deadline are bound by the caller; the flaw here is only the
// missing s-malleability guard.
contract V { function check(bytes32 h, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external pure returns (address) { require(nonce > 0 && deadline > 0, "bind"); return ecrecover(h, v, r, s); } }
