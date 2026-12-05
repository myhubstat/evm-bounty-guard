// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
contract V { using SafeERC20 for IERC20; function pay(IERC20 t, address to, uint256 a) external { t.safeTransfer(to, a); } }
