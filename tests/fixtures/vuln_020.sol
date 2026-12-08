// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    // Assembly skips the ABI decoder's bool validation: a word like 2 or
    // 0x...0100 lands in `flag` with dirty high bits, so `flag == true`
    // and truthiness checks can disagree on the same input.
    function readFlag() external pure returns (bool flag) {
        assembly {
            flag := calldataload(4)
        }
    }
}
