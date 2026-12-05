// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V { function collect(address to, uint256 a) external { payable(to).transfer(a); } }
