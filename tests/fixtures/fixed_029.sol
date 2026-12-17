// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    uint256 public supply; uint256 public assets;
    function totalSupply() public view returns (uint256) { return supply; }
    function totalAssets() public view returns (uint256) { return assets; }
    function _decimalsOffset() internal pure returns (uint8) { return 6; }
    // Fixed: virtual offset makes donation capture unprofitable.
    function convertToShares(uint256 amount) public view returns (uint256) {
        return amount * (totalSupply() + 10 ** _decimalsOffset()) / (totalAssets() + 1);
    }
}
