// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    uint256 public totalShares;
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;

    // unchecked disables Solidity 0.8 overflow checks on the vault's
    // share accounting: a deposit near 2**256 wraps totalShares /
    // balanceOf instead of reverting, corrupting every later
    // convertToAssets / convertToShares price.
    function deposit(uint256 assets, uint256 shares) external {
        unchecked {
            totalAssets += assets;
            totalShares += shares;
            balanceOf[msg.sender] += shares;
        }
    }
}
