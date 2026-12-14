// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    // Copies the callee's entire returndata with no cap: a hostile target
    // returns megabytes and memory-expansion gas bricks the caller
    // (returndata bomb; untrusted-input exhaustion, RUSTSEC-2026-0650 class).
    function fetch(address target, bytes calldata payload) external returns (bytes memory out) {
        (bool ok, ) = target.call(payload);
        require(ok, "call failed");
        assembly {
            out := mload(0x40)
            mstore(out, returndatasize())
            returndatacopy(add(out, 0x20), 0, returndatasize())
            mstore(0x40, add(add(out, 0x20), returndatasize()))
        }
    }
}
