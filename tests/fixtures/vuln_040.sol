// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract V {
    // Bridge message handler that demands an exact payload length.
    // When the sender appends a new field (forward-compatible
    // evolution), every message is rejected and the channel is cut
    // off instead of the unknown trailing field being ignored.
    function handleMessage(bytes calldata data) external {
        require(data.length == 64, "bad length");
        (uint256 amount, address to) = abi.decode(data, (uint256, address));
        payable(to).transfer(amount);
    }
}
