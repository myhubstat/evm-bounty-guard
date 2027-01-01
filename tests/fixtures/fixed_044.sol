// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    bool internal locked;
    function execute(address target, uint256 amount) external {
        require(!locked, "locked");
        locked = true;
        (bool ok, ) = target.call{value: amount}("");
        locked = false;
        require(ok, "call failed");
    }
}
