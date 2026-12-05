// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function pay(address t, address to, uint256 a) external { (bool ok, ) = t.call(abi.encodeWithSelector(bytes4(keccak256("transfer(address,uint256)")), to, a)); } }
