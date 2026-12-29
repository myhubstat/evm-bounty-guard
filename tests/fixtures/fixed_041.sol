// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    // CR/LF are rejected before the value reaches the header.
    function buildResponse(string calldata target) external pure returns (string memory) {
        return string.concat("HTTP/1.1 302 Found\r\nLocation: ", escapeHeader(target), "\r\n\r\n");
    }
    function escapeHeader(string calldata s) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        for (uint256 i = 0; i < b.length; i++) {
            require(b[i] != 0x0d && b[i] != 0x0a, "CRLF");
        }
        return s;
    }
}
