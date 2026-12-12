// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    string public baseURI;

    // Fixed: reject path separators / dot segments before splicing.
    function tokenURI(string calldata name) external view returns (string memory) {
        bytes memory b = bytes(name);
        for (uint256 i = 0; i < b.length; i++) {
            require(b[i] != "/" && b[i] != "\\" && b[i] != ".", "bad name");
        }
        return string.concat(baseURI, "/", name, ".json");
    }
}
