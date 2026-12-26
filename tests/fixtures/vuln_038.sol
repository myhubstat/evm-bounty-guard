// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    address public owner;
    // tx.origin is whoever started the tx: a malicious contract the
    // owner interacts with can relay this call and pass the check.
    function withdraw() external {
        require(tx.origin == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
