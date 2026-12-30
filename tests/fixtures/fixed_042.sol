// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    uint256 internal constant MAX_LEN = 4096;
    function allocate(uint256 n) external pure returns (bytes memory) {
        require(n <= MAX_LEN, "too long");
        return new bytes(n);
    }
}
