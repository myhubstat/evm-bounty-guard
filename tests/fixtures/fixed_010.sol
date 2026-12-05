// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface Agg { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract V { Agg feed; uint256 maxDelay = 3600; function price() external view returns (int256) { (, int256 p, , uint256 updatedAt, ) = feed.latestRoundData(); require(updatedAt != 0 && block.timestamp - updatedAt <= maxDelay, "stale"); return p; } }
