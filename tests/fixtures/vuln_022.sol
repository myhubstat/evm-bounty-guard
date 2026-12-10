// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    // User-controlled `name` is spliced into JSON metadata with no
    // escaping: a name containing `","admin":true,"x":"` breaks out of
    // the string field and injects attacker-chosen JSON keys that
    // marketplaces / indexers then trust.
    function tokenURI(string calldata name) external pure returns (string memory) {
        return string(
            abi.encodePacked('{"name":"', name, '","symbol":"V"}')
        );
    }
}
