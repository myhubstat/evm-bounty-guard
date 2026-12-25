// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    address public owner;
    // Malleability and zero-address are guarded, but nothing binds
    // this signature to a single use: anyone can resubmit it forever.
    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0, "malleable");
        address signer = ecrecover(h, v, r, s);
        require(signer != address(0) && signer == owner, "not owner");
    }
}
