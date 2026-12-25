// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    address public owner;
    function claim(bytes32 h, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(nonce > 0 && block.timestamp <= deadline, "bind");
        require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0, "malleable");
        address signer = ecrecover(h, v, r, s);
        require(signer != address(0), "invalid signature");
        require(signer == owner, "not owner");
    }
}
