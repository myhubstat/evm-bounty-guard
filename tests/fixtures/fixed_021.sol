// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    uint256 public totalShares;
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;

    // Accounting stays checked; unchecked is only used for the loop
    // counter, which cannot overflow in practice.
    function deposit(uint256 assets, uint256 shares) external {
        totalAssets += assets;
        totalShares += shares;
        balanceOf[msg.sender] += shares;
    }

    function sum(uint256[] calldata xs) external pure returns (uint256 s) {
        for (uint256 i = 0; i < xs.length;) {
            s += xs[i];
            unchecked {
                ++i;
            }
        }
    }
}
