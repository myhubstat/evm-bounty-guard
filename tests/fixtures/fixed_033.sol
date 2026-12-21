// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
    function increaseAllowance(address spender, uint256 added) external returns (bool);
}
contract F {
    IERC20 public token;
    function raiseAllowance(address spender, uint256 added) public {
        require(token.increaseAllowance(spender, added), "approve failed");
    }
}
