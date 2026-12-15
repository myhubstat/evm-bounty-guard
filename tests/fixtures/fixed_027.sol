// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    // Fixed: success flag checked before decoding.
    function price(address oracle) external returns (uint256) {
        (bool ok, bytes memory data) = oracle.call(abi.encodeWithSignature("latestPrice()"));
        require(ok, "oracle call failed");
        return abi.decode(data, (uint256));
    }
}
