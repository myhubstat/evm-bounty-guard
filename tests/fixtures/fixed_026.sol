// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    uint256 internal constant MAX_RETURNDATA = 4096;

    // Fixed: returndatasize is capped before copying.
    function fetch(address target, bytes calldata payload) external returns (bytes memory out) {
        (bool ok, ) = target.call(payload);
        require(ok, "call failed");
        assembly {
            if gt(returndatasize(), MAX_RETURNDATA) { revert(0, 0) }
            out := mload(0x40)
            mstore(out, returndatasize())
            returndatacopy(add(out, 0x20), 0, returndatasize())
            mstore(0x40, add(add(out, 0x20), returndatasize()))
        }
    }
}
