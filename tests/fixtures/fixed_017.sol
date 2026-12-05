// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    address public owner;
    bool public locked;

    // Guard applies regardless of destination: no owner carve-out.
    function closeAccount(address to) external {
        require(!locked, "guarded");
        payable(to).transfer(address(this).balance);
    }

    function rescue(address to) external {
        require(!locked, "guarded");
        payable(to).transfer(address(this).balance);
    }
}
