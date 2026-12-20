// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address f, address t, uint256 a) external returns (bool);
    function balanceOf(address a) external view returns (uint256);
}

contract F {
    IERC20 public asset;
    mapping(address => uint256) public shares;
    // Fixed: credit only the measured balance delta.
    function deposit(uint256 amount) external {
        uint256 before = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer failed");
        uint256 received = asset.balanceOf(address(this)) - before;
        shares[msg.sender] += received;
    }
}
