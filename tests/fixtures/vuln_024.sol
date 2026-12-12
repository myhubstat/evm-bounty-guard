// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    string public baseURI;

    // Caller-supplied name is spliced straight into a metadata path:
    // name = "../../other-collection/1" escapes baseURI and points
    // tokenURI at metadata outside this collection (lettre
    // FileTransport::read path traversal, RUSTSEC-2026-0665).
    function tokenURI(string calldata name) external view returns (string memory) {
        return string.concat(baseURI, "/", name, ".json");
    }
}
