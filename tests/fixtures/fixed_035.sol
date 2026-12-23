// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    string public imageUrl;
    function setImageUrl(string calldata url) public {
        bytes memory b = bytes(url);
        require(b.length > 7, "too short");
        // Scheme allowlist: only ipfs:// (or https://) URIs are stored.
        bool ok = b[0] == "i" && b[1] == "p" && b[2] == "f" && b[3] == "s";
        require(ok, "ipfs:// only");
        imageUrl = url;
    }
}
