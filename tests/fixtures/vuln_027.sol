// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    // Decodes returndata without checking ok: on failure `data` is
    // revert/error bytes decoded as a trusted price (validation skip,
    // serde_json RUSTSEC-2026-0649 hazard class).
    function price(address oracle) external returns (uint256) {
        (bool ok, bytes memory data) = oracle.call(abi.encodeWithSignature("latestPrice()"));
        return abi.decode(data, (uint256));
    }
}
