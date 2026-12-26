// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    address public owner;
    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
