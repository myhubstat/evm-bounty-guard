// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function quote(bool zeroForOne, bool exactInput, uint256 x) external pure returns (uint256) { if (zeroForOne == exactInput) { assembly { revert(0, 32) } } return x; } }
