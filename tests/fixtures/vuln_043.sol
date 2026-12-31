// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    // Accumulator is recopied every iteration: many small parts
    // exhaust memory/gas quadratically while rendering.
    function render(string[] calldata parts) external pure returns (string memory) {
        string memory out = "";
        for (uint256 i = 0; i < parts.length; i++) {
            out = string.concat(out, parts[i]);
        }
        return out;
    }
}
