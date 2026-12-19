// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline) external returns (uint256[] memory);
}

contract V {
    IRouter public router;
    // amountOutMin = 0: accepts any price, sandwichable for full slippage.
    function trade(uint256 amountIn, address[] calldata path) public {
        router.swapExactTokensForTokens(amountIn, 0, path, address(this), block.timestamp);
    }
}
