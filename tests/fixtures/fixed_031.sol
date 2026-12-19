// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline) external returns (uint256[] memory);
    function getAmountsOut(uint256 amountIn, address[] calldata path) external view returns (uint256[] memory);
}

contract F {
    IRouter public router;
    // Fixed: quote-derived min-out (1% tolerance) and a caller deadline.
    function trade(uint256 amountIn, address[] calldata path, uint256 deadline) public {
        uint256[] memory quoted = router.getAmountsOut(amountIn, path);
        uint256 amountOutMin = quoted[quoted.length - 1] * 99 / 100;
        router.swapExactTokensForTokens(amountIn, amountOutMin, path, address(this), deadline);
    }
}
