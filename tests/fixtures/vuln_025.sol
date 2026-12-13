// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    // Recursive descent over nested, caller-supplied payloads with no
    // depth bound: crafted nesting recurses until stack/gas exhaustion
    // (serde_json Value-from-untrusted-input stack overflow,
    // RUSTSEC-2026-0650 hazard class).
    function parseNested(bytes calldata payload) external pure returns (uint256) {
        if (payload.length == 0) return 0;
        return 1 + this.parseNested(payload[1:]);
    }
}
