// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    uint256 public supply; uint256 public assets;
    function totalSupply() public view returns (uint256) { return supply; }
    function totalAssets() public view returns (uint256) { return assets; }
    // No offset protection: first depositor + donation
    // rounds the next depositor to zero shares.
    function convertToShares(uint256 amount) public view returns (uint256) {
        return amount * totalSupply() / totalAssets();
    }
}
