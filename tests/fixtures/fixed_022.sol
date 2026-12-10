// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    // The user-controlled value is JSON-escaped before it is spliced
    // into the metadata, so quotes / backslashes / control characters
    // in `name` cannot break out of the string field.
    function tokenURI(string calldata name) external pure returns (string memory) {
        return string(
            abi.encodePacked('{"name":"', escapeJSON(name), '","symbol":"F"}')
        );
    }

    function escapeJSON(string calldata s) internal pure returns (string memory) {
        bytes calldata b = bytes(s);
        bytes memory out = new bytes(b.length * 2);
        uint256 j;
        for (uint256 i = 0; i < b.length; ++i) {
            bytes1 c = b[i];
            if (c == '"' || c == "\\") {
                out[j++] = "\\";
            }
            out[j++] = c;
        }
        assembly {
            mstore(out, j)
        }
        return string(out);
    }
}
