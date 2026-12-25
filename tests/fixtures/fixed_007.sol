// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function check(bytes32 h, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external pure returns (address) { require(nonce > 0 && deadline > 0, "bind"); require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0, "malleable"); require(v == 27 || v == 28, "v"); return ecrecover(h, v, r, s); } }
