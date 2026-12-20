// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}
contract V {
    IERC20 public token;
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) public {
        token.transferFrom(msg.sender, address(this), amount);
        credited[msg.sender] += amount;
    }
}
