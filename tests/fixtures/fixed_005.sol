// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function collect(address to, uint256 a) external { require(to != address(0), "zero"); payable(to).transfer(a); } }
