// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    // CCIP-Read style gateway response builder: the user-supplied
    // redirect target is spliced into a Location header unchecked.
    // A value containing CR/LF injects extra headers / splits the
    // response (header injection).
    function buildResponse(string calldata target) external pure returns (string memory) {
        return string.concat("HTTP/1.1 302 Found\r\nLocation: ", target, "\r\n\r\n");
    }
}
