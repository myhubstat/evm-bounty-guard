// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    mapping(bytes32 => bool) public claimed;

    // abi.encode length-prefixes dynamic values, so field boundaries
    // cannot be shifted by the caller.
    function claimId(string memory name, string memory tag) external pure returns (bytes32) {
        return keccak256(abi.encode(name, tag));
    }

    // A single dynamic value in packed encoding is unambiguous.
    function tagHash(string memory tag, uint256 value) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(tag, value));
    }
}
