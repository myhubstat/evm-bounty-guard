// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract V is ReentrancyGuard { function tokenReceived(address, uint256, bytes calldata) external nonReentrant { } }
