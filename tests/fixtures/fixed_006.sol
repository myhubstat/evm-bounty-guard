// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { address owner; function admin() external { require(msg.sender == owner, "no"); } }
