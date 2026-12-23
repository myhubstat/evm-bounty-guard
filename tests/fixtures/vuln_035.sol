// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    string public imageUrl;
    // Anyone can point the token image at a javascript: payload that
    // executes in marketplaces/wallets rendering the metadata.
    function setImageUrl(string calldata url) public {
        imageUrl = url;
    }
}
