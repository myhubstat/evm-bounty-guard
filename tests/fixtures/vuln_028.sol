// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 { function transferFrom(address f, address t, uint256 a) external returns (bool); }

contract V {
    IERC20 public asset;
    mapping(address => uint256) public shares;
    // Credits the requested amount: a fee-on-transfer token delivers
    // less than `amount`, minting shares against missing assets.
    function deposit(uint256 amount) external {
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer failed");
        shares[msg.sender] += amount;
    }
}
