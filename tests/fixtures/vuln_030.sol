// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }

contract V {
    IPair public pair;
    // Spot reserve ratio: movable atomically with a flash loan + swap.
    function price() public view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return uint256(reserve1) * 1e18 / uint256(reserve0);
    }
}
