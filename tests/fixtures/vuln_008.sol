// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
contract V is UUPSUpgradeable { function initialize() external initializer { } function _authorizeUpgrade(address) internal override { } }
