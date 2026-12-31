// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    uint256 internal constant MAX_PARTS = 32;
    function render(string[] calldata parts) external pure returns (string memory) {
        require(parts.length <= MAX_PARTS, "too many");
        string memory out = "";
        for (uint256 i = 0; i < parts.length; i++) {
            out = string.concat(out, parts[i]);
        }
        return out;
    }
}
