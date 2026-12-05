// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface Pool { function collectProtocol(uint256 a, address to) external returns (uint256); }
contract V { Pool pool; function c() external { pool.collectProtocol{gas: 300_000}(0, address(this)); } }
