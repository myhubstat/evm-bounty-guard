// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
}
contract V {
    IERC20 public token;
    function setAllowance(address spender, uint256 amount) public {
        require(token.approve(spender, amount), "approve failed");
    }
}
