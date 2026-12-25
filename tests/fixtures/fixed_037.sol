// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    address public owner;
    mapping(address => uint256) public nonces;
    function claim(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 h = keccak256(abi.encode(address(this), amount, nonces[owner]++, deadline));
        require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0, "malleable");
        address signer = ecrecover(h, v, r, s);
        require(signer != address(0) && signer == owner, "not owner");
    }
}
