// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    mapping(address => uint256) public credit;
    function deposit() public payable {
        credit[msg.sender] += msg.value;
    }
    function multicall(bytes[] calldata calls) public payable {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = address(this).delegatecall(calls[i]);
            require(ok, "call failed");
        }
    }
}
