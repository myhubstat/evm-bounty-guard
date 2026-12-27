// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    // One recipient whose fallback reverts blocks the whole batch:
    // nobody after them gets paid, and retrying hits the same wall.
    function distribute(address[] calldata recipients, uint256 amount) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            (bool success, ) = recipients[i].call{value: amount}("");
            require(success, "payment failed");
        }
    }
}
