// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract F {
    // Minimum-length check: known fields are decoded, unknown
    // trailing fields appended by a newer sender are ignored.
    function handleMessage(bytes calldata data) external {
        require(data.length >= 64, "too short");
        (uint256 amount, address to) = abi.decode(data[:64], (uint256, address));
        payable(to).transfer(amount);
    }
}
