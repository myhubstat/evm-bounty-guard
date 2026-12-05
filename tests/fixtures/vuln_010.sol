// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface Agg { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract V { Agg feed; function price() external view returns (int256) { (, int256 p, , , ) = feed.latestRoundData(); return p; } }
