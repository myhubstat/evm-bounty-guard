// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    uint256 internal constant MAX_DEPTH = 32;

    // Fixed: depth is threaded through and bounded before recursing.
    function parseNested(bytes calldata payload, uint256 depth) external pure returns (uint256) {
        require(depth < MAX_DEPTH, "too deep");
        if (payload.length == 0) return 0;
        return 1 + this.parseNested(payload[1:], depth + 1);
    }
}
