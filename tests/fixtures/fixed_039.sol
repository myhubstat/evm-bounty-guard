// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    mapping(address => uint256) public credit;
    // Pull pattern: record a credit per recipient; each claims their
    // own, so one bad fallback can only block itself.
    function distribute(address[] calldata recipients, uint256 amount) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            credit[recipients[i]] += amount;
        }
    }
    function claim() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "payment failed");
    }
}
