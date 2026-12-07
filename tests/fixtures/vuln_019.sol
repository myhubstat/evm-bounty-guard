// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    mapping(bytes32 => bool) public claimed;

    // Packed encoding has no length prefix: ("ab", "c") and ("a", "bc")
    // produce the same hash, so one claim can be replayed as another.
    function claimId(string memory name, string memory tag) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(name, tag));
    }
}
