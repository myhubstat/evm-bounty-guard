// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    bool internal locked;
    function execute(address target, uint256 amount) external {
        require(!locked, "locked");
        locked = true;
        (bool ok, ) = target.call{value: amount}("");
        if (ok) {
            locked = false;
        }
    }
}
