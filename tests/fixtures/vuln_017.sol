// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    address public owner;
    bool public locked;

    // Guard OR'd with an owner-destination carve-out: closing to the
    // owner skips the lock entirely.
    function closeAccount(address to) external {
        require(!locked || to == owner, "guarded");
        payable(to).transfer(address(this).balance);
    }

    // Guard only applied to non-owner destinations: same carve-out,
    // written as an if.
    function rescue(address to) external {
        if (to != owner) {
            require(!locked, "guarded");
        }
        payable(to).transfer(address(this).balance);
    }
}
