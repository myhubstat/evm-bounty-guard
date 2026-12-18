// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
interface IOracle { function consult(address token, uint256 amountIn) external view returns (uint256); }

contract F {
    IPair public pair;
    IOracle public twapOracle;
    address public token;
    // Fixed: TWAP consult, not the manipulable spot reserve ratio.
    function price() public view returns (uint256) {
        return twapOracle.consult(token, 1e18);
    }
}
