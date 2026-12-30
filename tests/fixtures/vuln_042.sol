// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    // Allocation size comes straight from the caller: a huge n makes
    // a tiny call burn quadratic memory-expansion gas / OOG.
    function allocate(uint256 n) external pure returns (bytes memory) {
        return new bytes(n);
    }
}
