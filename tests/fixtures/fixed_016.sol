// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    struct Entry {
        address account;
        uint256 amount;
    }

    mapping(address => uint256) public amounts;
    mapping(address => bool) internal seen;

    function setAmounts(Entry[] calldata entries) external {
        for (uint256 i = 0; i < entries.length; i++) {
            require(!seen[entries[i].account], "entry listed twice");
            seen[entries[i].account] = true;
            amounts[entries[i].account] = entries[i].amount;
        }
    }
}
