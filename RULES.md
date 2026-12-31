# evm-bounty-guard detector rules (v1.29.0)

43 detectors are implemented in `evm_guard.py` (EBG-001–EBG-043), each with a
vulnerable and a fixed fixture in `tests/fixtures/`. The 14 entries marked
"FUTURE" below are one-line ideas only — no pattern, no code, no test — and
are not counted in the detector total.

## Implemented

- **EBG-001** — `tokenReceived` callback without `nonReentrant`.
- **EBG-002** — Low-level `.call(abi.encodeWithSelector(...transfer...))` without return-data boolean decoding.
- **EBG-003** — Public/external `sweepToken` / `rescueERC20` / `unwrapWETH9` without access control.
- **EBG-004** — Hardcoded `POOL_INIT_CODE_HASH`.
- **EBG-005** — `collect()` / `withdraw(address ...)` body never checks recipient `!= address(0)`.
- **EBG-006 / EVM-012 (`eip7702-delegation-guard`)** — `tx.origin == msg.sender` checks that break under EIP-7702 delegated EOAs.
- **EBG-007 / EVM-027 (`ecdsa-s-malleability`)** — Raw `ecrecover` without `s <= secp256k1n/2` and `v in {27, 28}`.
- **EBG-008 / EVM-023 (`uups-impl-initializer`)** — `UUPSUpgradeable` implementation without `_disableInitializers()` in the constructor.
- **EBG-009 / EVM-015 (`merkle-double-hash-leaf`)** — `keccak256(abi.encodePacked(account, amount))` leaf without double hashing.
- **EBG-010 / EVM-017 (`chainlink-stale-round`)** — `latestRoundData` used without checking `updatedAt`.
- **EBG-011 / EVM-008 (`protocol-fee-collector-gas-cap`)** — Hardcoded `collectProtocol{gas: 300_000}` calls.
- **EBG-012 / EVM-020 (`eip712-cached-chainid`)** — Immutable `DOMAIN_SEPARATOR` cache that does not recompute when `block.chainid` changes.
- **EBG-013 / EVM-026 (`erc3156-flash-initiator`)** — `onFlashLoan` that does not verify `initiator == address(this)`.
- **EBG-014 / EVM-007 (`dex223-quoteswap-retdata-length`)** — `delegatecall` quote wrappers checking `retdata.length >= 32` instead of `== 32`.
- **EBG-015 / EVM-006 (`dex223-quoteswap-exact-out-inversion`)** — Quote blocks branching on `if (zeroForOne)` instead of `if (zeroForOne == exactInput)`.
- **EBG-016** — Loop writes a mapping keyed by an array element (e.g. `amounts[entries[i].account] = ...`) without a duplicate guard — later entry silently overwrites. Same hazard class as Tari-ootle `parse_blobs` (Nov 2026).
- **EBG-017** — Guard (lock / pause / CPI / allowlist / timelock) skipped when the destination is the owner/authority — `require(!locked || to == owner)` or `if (to != owner) { require(!locked); }`. Privileged carve-out that lets a caller route funds through the owner to bypass the guard. Same hazard class as Token-2022 CPI-guard close-steal, solana-program/token-2022 #1687 (Nov 2026).

- **EBG-018** — `delegatecall` to a caller-supplied address parameter with no allowlist / trusted-implementation check in the body. The target's code runs against this contract's storage and balance: a complete storage-isolation breach. Same hazard class as SlopDotCash #4048 (Dec 2026), where private traces and security reports shared one R2 bucket so one export credential reached both. A fixed immutable implementation, or `require(target == implementation)` / `require(allowlist[target])`, does not fire.

- **EBG-019** — `keccak256(abi.encodePacked(...))` over two or more dynamic values (string / bytes / array parameters). Packed encoding writes no length prefix, so the field boundary is attacker-controlled: `("ab", "c")` and `("a", "bc")` hash identically. Same hazard class as serde_json RawValue deserialization skipping JSON validation (RUSTSEC-2026-0649, Dec 2026), where unvalidated embedded data let a caller inject structure. `abi.encode` (length-prefixed) and a single dynamic value do not fire.
- **EBG-020** — Assembly `calldataload`/`mload` assigned straight into a `bool`/`address` variable with no `and(...)` mask. The ABI decoder validates bool in {0,1} and cleans address high bits; raw assembly does neither, so dirty bits make `flag == true` disagree with truthiness. Same hazard class as serde_json deserializing a bool map key into UB on non-ASCII input (RUSTSEC-2026-0659, Dec 2026). Masked loads do not fire.
- **EBG-021** — `unchecked { }` arithmetic on share/asset accounting (`totalShares`/`totalAssets`/`totalSupply`/`balanceOf[...] +=`/`-=`). `unchecked` disables Solidity 0.8 overflow checks, so boundary deposits/withdrawals wrap the accounting instead of reverting and corrupt vault pricing. Same hazard class as the serde_json RUSTSEC-2026-0649/0650/0659 cluster (Dec 2026): a validation layer switched off on attacker-influenced values. `unchecked` loop counters and checked accounting do not fire.
- **EBG-022** — Unescaped variable spliced into a JSON metadata string (`abi.encodePacked('{"name":"', name, ...)` / `string.concat`). A quote in the value breaks out of its field and injects attacker-chosen JSON keys that marketplaces/indexers trust. Same injection hazard class as the lettre RUSTSEC-2026-0668/0669 cluster (Dec 2026): CR/LF in header names / SMTP arguments escaping their field. Values passed through an `escapeJSON`-style helper do not fire.
- **EBG-023** — Merkle multi-proof verifier reuses a cached inner-node hash (`hash = cache[idx]`) without comparing it to the hash derived from the current opening. All openings share the root, so one valid opening makes every later leaf accepted. Same soundness bug as ark-crypto-primitives `MultiPath::verify` (RUSTSEC-2026-0664, Dec 2026). Verifiers that compute the node hash and require equality with the cached value do not fire.

- **EBG-026** — Assembly `returndatacopy(..., returndatasize())` copies the callee's full returndata with no size cap. The callee controls `returndatasize`, so a hostile target returns megabytes and memory-expansion gas griefs/bricks the caller (returndata bomb). Same untrusted-input resource-exhaustion class as serde_json parsing `Value` from untrusted input (RUSTSEC-2026-0650, Dec 2026). A `returndatasize()` cap check before copying does not fire.
- **EBG-027** — Low-level call returndata decoded without checking the success flag: `(bool ok, bytes memory data) = target.call(...); abi.decode(data, ...)` with no `require(ok)`. On failure `data` is revert/error bytes, so decoding it as a trusted return value skips validation of untrusted bytes. Same class as serde_json `RawValue` deserialization skipping JSON validation (RUSTSEC-2026-0649, Dec 2026). A `require(ok)` / `if (!ok)` check before decoding does not fire.
- **EBG-028** — Deposit credits shares/tokens for the requested `transferFrom(msg.sender, address(this), amount)` without measuring the actual balance delta. Fee-on-transfer or rebasing tokens deliver less than `amount`, so shares are minted against assets that never arrived and existing holders are diluted. Crediting the measured `balanceOf(address(this))` before/after delta does not fire. Verify what actually arrived, not what was requested — the same completeness discipline as checking every lockfile copy in a dependency bump (Dec 2026).
- **EBG-029** — ERC-4626-style share pricing `amount * totalSupply() / totalAssets()` with no virtual offset or dead shares. A first depositor deposits 1 wei, donates directly to the vault to inflate the share price, and the next depositor rounds to zero shares while their assets are captured. A virtual decimals offset (`totalSupply() + 10**offset`) or locked dead shares does not fire (Dec 2026).
- **EBG-030** — AMM spot price taken straight from `getReserves()` (`reserve1 * 1e18 / reserve0`) with no TWAP or oracle check. Reserves can be moved inside a single transaction with a flash loan and a swap, so any valuation, collateral check or mint priced off the spot ratio can be manipulated atomically. A TWAP (`observe`/`consult`/cumulative price) or Chainlink `latestRoundData` does not fire (Dec 2026).
- **EBG-031** — AMM swap with `amountOutMin` hard-coded to `0` (often paired with `deadline = block.timestamp`). Zero minimum-out accepts any execution price, so a sandwich attack or pool manipulation in the same block extracts the full slippage. A quote/TWAP-derived min-out with a caller-supplied deadline does not fire (Dec 2026).
- **EBG-032** — ERC20 `transfer`/`transferFrom` called as a bare statement, return value ignored. Non-reverting tokens report failure only via the bool, so accounting credits a transfer that never happened. `require(token.transfer(...))` / SafeERC20 `safeTransfer` does not fire (Dec 2026).
- **EBG-033** — ERC20 `approve(spender, amount)` with no `increaseAllowance`/`decreaseAllowance` and no reset-to-0 first. Changing a nonzero allowance directly lets the spender front-run and spend both the old and the new amount (Dec 2026).
- **EBG-034** — `multicall(...) payable` that `delegatecall`s into itself while some function credits `msg.value`. Nested entry reuses the full original value in every subcall, crediting one payment multiple times; make multicall non-payable or account value per subcall (nested-entry hazard class, wasmtime RUSTSEC-2026-0691, Dec 2026).
- **EBG-035** — `set*Uri/set*Url/set*Image(string)` storing a user-controlled metadata URI with no scheme check. A `javascript:` or `data:text/html` value executes in renderers; allowlist `ipfs://` / `https://` prefixes (URI-scheme XSS class, ammonia RUSTSEC-2026-0716, Dec 2026).
- **EBG-036** — `address signer = ecrecover(...)` trusted with no `address(0)` check. Invalid signatures return the zero address; require `signer != address(0)` before ownership/allowlist comparisons (unchecked-null-return class, tao RUSTSEC-2026-0717, Dec 2026). Distinct from EBG-007 s-malleability.
- **EBG-037** — `ecrecover(...)` accepted with no nonce and no deadline/expiry anywhere in the file. The signed payload is replayable indefinitely; bind a per-signer nonce and expiry into the hash (validation-skip class, serde_json RUSTSEC-2026-0649, Dec 2026). Distinct from EBG-007/EBG-036.
- **EBG-038** — `tx.origin == owner` (or admin/governance) authorization. `tx.origin` is the EOA that started the transaction, so a malicious contract the owner interacts with can relay the call and pass; authorize on `msg.sender`. Distinct from EBG-006 (identity-validation class, url RUSTSEC-2026-0592, Dec 2026).
- **EBG-039** — push-payment loop that `require(success)`s each value call. One recipient whose fallback reverts (or griefs gas) reverts the whole batch, so nobody after them is paid and retries hit the same wall; use pull payments, or record a credit and continue on failure (single-message DoS class, zbus RUSTSEC-2026-0724, Dec 2026).
- **EBG-040** — exact-length calldata/message check (`data.length == N` / `!= N` revert). Message formats evolve by appending fields; demanding an exact length rejects every message from an upgraded sender and cuts the channel off, where the unknown trailing field should be ignored. Check a minimum length and decode only the known prefix (unknown-field strictness DoS class, zbus RUSTSEC-2026-0724, Dec 2026).
- **EBG-041** — unescaped variable spliced into an HTTP header/response string built around a `\r\n` literal (CCIP-Read gateway / offchain response builders). A value containing CR/LF breaks out of its header and injects attacker-chosen headers or splits the response; reject or escape CR/LF before splicing (header-injection class, tiny_http RUSTSEC-2026-0729/-0730, Dec 2026).
- **EBG-042** — memory allocation sized by an uncapped untrusted length (`new bytes(n)` / `new T[](n)` with no `require(n <= cap)`). A huge n forces quadratic memory-expansion cost or an out-of-gas revert from a tiny input; cap the length before allocating (untrusted-data memory-amplification class, zvariant RUSTSEC-2026-0741 / zbus RUSTSEC-2026-0740, Dec 2026).
- **EBG-043** — string/bytes concatenation inside a loop (`string.concat` / `bytes.concat` / `abi.encodePacked` in a for/while body) with no total-length cap. The accumulator is recopied every iteration, so many small untrusted parts exhaust memory/gas quadratically during rendering or metadata building; pre-size one buffer or cap the total length (named-string memory-exhaustion class, fulgur RUSTSEC-2026-0747, Dec 2026).

## Future work (not implemented)

- **EVM-009 (`erc4626-share-inflation`)** — `totalAssets()` / `convertToShares()` vault formulas without virtual share/asset offsets.
- **EVM-010 (`eip1153-transient-guard`)** — `tload`/`tstore` reentrancy locks across delegatecall boundaries.
- **EVM-011 (`uni-v4-hook-delta`)** — `beforeSwap`/`afterSwap` hook return deltas leaving unsettled currency balances.
- **EVM-013 (`view-reentrancy-oracle`)** — `get_virtual_price()` and pool invariant reads during unguarded ETH/ERC-223 callbacks.
- **EVM-014 (`permit2-witness-validation`)** — `permitWitnessTransferFrom` binding `msg.sender` and recipient in the EIP-712 witness struct.
- **EVM-016 (`l2-sequencer-grace-period`)** — Base/Arbitrum/Optimism Chainlink price reads checking sequencer uptime and `GRACE_PERIOD_TIME`.
- **EVM-018 (`safe-mint-reentrancy`)** — State updates placed after `_safeMint` or `_safeTransferFrom` receiver hooks.
- **EVM-019 (`diamond-slot-collision`)** — `keccak256("...") - 1` namespace slots across EIP-2535 facets.
- **EVM-021 (`fot-balance-delta`)** — `transferFrom(sender, address(this), amount)` crediting `amount` without measuring `balanceAfter - balanceBefore`.
- **EVM-022 (`self-transfer-guard`)** — Custom `transfer(to, amount)` loading cached balances before writing when `from == to`.
- **EVM-024 (`aa-paymaster-postop`)** — `validatePaymasterUserOp` and `postOp` gas limits under ERC-4337.
- **EVM-025 (`eip1967-beacon-slot`)** — EIP-1967 beacon and admin storage slot constants.
- **EVM-028 (`multicall-msgvalue-loop`)** — `delegatecall` loops inside payable `multicall(bytes[])` reusing `msg.value`.
- **EVM-029 (`timelock-min-delay`)** — `updateDelay` / timelock constructors allowing `minDelay == 0` without queued execution.
