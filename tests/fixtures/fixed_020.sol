// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    // Mask to the low bit so only 0/1 can ever land in the bool.
    function readFlag() external pure returns (bool flag) {
        assembly {
            flag := and(calldataload(4), 1)
        }
    }

    // Mask to 160 bits so no dirty high bits survive in the address.
    function readAccount() external pure returns (address account) {
        assembly {
            account := and(calldataload(36), 0xffffffffffffffffffffffffffffffffffffffff)
        }
    }
}
