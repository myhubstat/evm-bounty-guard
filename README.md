# 🛡️ evm-bounty-guard

**Zero-dependency static security analyzer for EVM & Solidity smart contracts** — purpose-built for auditing DeFi pools, ERC-20/ERC-223 token bridges, `CREATE2` deterministic factories, and custodial routers.

[![Release](https://img.shields.io/badge/release-v1.30.0-brightgreen)](https://github.com/myhubstat/evm-bounty-guard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## 🔍 Built-in Vulnerability Detectors — 44 implemented

Every detector has a vulnerable and a fixed fixture under `tests/fixtures/`
and is covered by `tests/test_evm_guard.py` (`python3 -m unittest discover -s tests`).
Detectors are regex / file-level heuristics, not AST analysis — treat each
finding as a lead to verify by hand.

| Detector ID | Severity | Pattern Detected |
|---|---|---|
| `EBG-001` | **Critical** | `tokenReceived` / ERC-223 callback without reentrancy lock |
| `EBG-002` | **High** | Unchecked low-level `.call(...)` ignoring boolean return data (skipped when the return data is decoded as a bool nearby) |
| `EBG-003` | **High** | Permissionless `sweepToken` / `unwrapWETH` / `rescueERC20` on contracts holding custodial deposits |
| `EBG-004` | **Medium** | Hardcoded `POOL_INIT_CODE_HASH` mismatch risk |
| `EBG-005` | **Medium** | `collect()` / `withdraw(address ...)` whose body never checks the recipient against `address(0)` |
| `EBG-006` | **High** | `tx.origin` used for authentication (breaks under EIP-7702 delegation) |
| `EBG-007` | **High** | `ecrecover` without an s-malleability guard (`s <= secp256k1n/2`, `v in {27,28}`) |
| `EBG-008` | **Medium** | `UUPSUpgradeable` implementation without `_disableInitializers()` |
| `EBG-009` | **Medium** | Merkle leaf hashed once with `keccak256(abi.encodePacked(account, amount))` — verify double-hashing |
| `EBG-010` | **High** | Chainlink `latestRoundData` used without checking `updatedAt` |
| `EBG-011` | **Medium** | `collectProtocol` called with a hardcoded 300k gas cap |
| `EBG-012` | **Medium** | `DOMAIN_SEPARATOR` cached as immutable without a `block.chainid` recompute |
| `EBG-013` | **High** | `onFlashLoan` does not verify `initiator == address(this)` |
| `EBG-014` | **Medium** | Quote wrapper checks `retdata.length >= 32` instead of `== 32` |
| `EBG-015` | **Medium** | Quote branch keys on `zeroForOne` without `exactInput` (Dex223 F-01 pattern) |
| `EBG-016` | **Medium** | Loop writes a mapping keyed by an array element without a duplicate guard — later entry silently overwrites (Tari-ootle `parse_blobs` pattern, Nov 2026) |
| `EBG-017` | **High** | Guard skipped when the destination is the owner/authority — `require(!locked \|\| to == owner)` or `if (to != owner) { require(!locked); }` (Token-2022 CPI-guard #1687 pattern, Nov 2026) |

| `EBG-018` | **Critical** | `delegatecall` to a caller-supplied address with no allowlist/trusted-implementation check — target code runs against this contract's storage (storage-isolation breach, SlopDotCash #4048 hazard class, Dec 2026) |
| `EBG-019` | **High** | `keccak256(abi.encodePacked(...))` over 2+ dynamic values (string/bytes/array) — no length prefix, attacker shifts field boundaries into hash collisions; use `abi.encode` (serde_json RawValue RUSTSEC-2026-0649 hazard class, Dec 2026) |
| `EBG-020` | **Medium** | Assembly `calldataload`/`mload` into a `bool`/`address` without masking — dirty high bits bypass ABI decoder validation; mask with `and(load, 1)` / `and(load, 0xff..ff)` (serde_json bool-key RUSTSEC-2026-0659 hazard class, Dec 2026) |
| `EBG-021` | **High** | `unchecked { }` arithmetic on share/asset accounting (`totalShares`/`totalAssets`/`balanceOf[...] +=`) — overflow wraps instead of reverting, corrupting vault pricing; keep accounting checked, `unchecked` only for loop counters (serde_json RUSTSEC-2026-0649/0650/0659 validation-off hazard class, Dec 2026) |
| `EBG-022` | **Medium** | Unescaped variable spliced into JSON metadata (`abi.encodePacked('{"name":"', name, ...)`) — a quote in the value injects attacker-chosen JSON keys; escape first (lettre RUSTSEC-2026-0668/0669 injection hazard class, Dec 2026) |

| `EBG-023` | **Critical** | Merkle multi-proof verifier reuses a cached inner-node hash without comparing it to the hash derived from the current opening — after one valid opening, later leaves are accepted unchecked; compute and require equality with the cache (ark-crypto-primitives `MultiPath::verify` RUSTSEC-2026-0664 hazard class, Dec 2026) |
| `EBG-024` | **Medium** | Caller-supplied segment spliced into a metadata path (`string.concat(baseURI, "/", name)`) without rejecting `../` — value escapes the base URI; reject `/` and `..` segments first (lettre `FileTransport::read` path-traversal RUSTSEC-2026-0665 hazard class, Dec 2026) |

| `EBG-025` | **Medium** | Recursive function with no depth bound — attacker-crafted nesting (nested bytes/multicall payloads) exhausts stack/gas; thread a depth counter and `require(depth < MAX_DEPTH)` (serde_json `Value`-from-untrusted-input stack-overflow RUSTSEC-2026-0650 hazard class, Dec 2026) |
| `EBG-026` | **Medium** | Unbounded `returndatacopy(..., returndatasize())` — callee-controlled size is a returndata bomb (memory-expansion gas griefing); cap `returndatasize()` before copying (untrusted-input exhaustion, serde_json RUSTSEC-2026-0650 hazard class, Dec 2026) |
| `EBG-027` | **Medium** | `abi.decode(data)` of low-level `.call` returndata without checking the success flag — revert/error bytes decoded as a trusted value; `require(ok)` before decoding (validation-skip, serde_json RawValue RUSTSEC-2026-0649 hazard class, Dec 2026) |
| `EBG-028` | **High** | Deposit credits shares for the requested `transferFrom` amount without measuring the actual `balanceOf(address(this))` delta — fee-on-transfer/rebasing tokens deliver less, minting shares against missing assets; credit the measured delta (verify what actually arrived, Dec 2026) |
| `EBG-029` | **High** | ERC-4626 share pricing `amount * totalSupply() / totalAssets()` with no virtual offset / dead shares — first-depositor + donation rounds the next depositor to zero shares (share-inflation attack); add a decimals offset or lock dead shares (Dec 2026) |
| `EBG-030` | **High** | AMM spot price from `getReserves()` reserve ratio (`reserve1 * 1e18 / reserve0`) with no TWAP/oracle — reserves are flash-loan movable in one transaction, so valuation/collateral priced off spot can be manipulated atomically; use a TWAP `consult`/`observe` or Chainlink (Dec 2026) |
| `EBG-031` | **High** | AMM swap with `amountOutMin = 0` (often `deadline = block.timestamp`) — accepts any execution price, so a sandwich/pool manipulation extracts the full slippage; pass a quote-derived min-out and a real deadline (Dec 2026) |
| `EBG-032` | **High** | ERC20 `transfer`/`transferFrom` return value ignored — false-returning tokens fail silently while accounting credits the transfer; use SafeERC20 or `require` the bool (Dec 2026) |
| `EBG-033` | **Medium** | ERC20 `approve()` allowance change with no zero-reset / `increaseAllowance` — spender front-runs the change and spends old + new allowance (Dec 2026) |
| `EBG-034` | **High** | Payable `multicall` + `delegatecall` to self — every subcall sees the full original `msg.value`, so one payment is credited N times; make multicall non-payable (nested-entry hazard class, wasmtime RUSTSEC-2026-0691, Dec 2026) |
| `EBG-035` | **Medium** | User-controlled metadata URI (`setImageUrl(string)`) stored with no scheme allowlist — a `javascript:` / `data:text/html` value is an XSS payload for marketplaces/wallets rendering it; require an `ipfs://` or `https://` prefix (URI-scheme XSS class, ammonia RUSTSEC-2026-0716, Dec 2026) |
| `EBG-036` | **High** | `ecrecover` result assigned and trusted with no `address(0)` check — an invalid signature returns the zero address (the EVM null return) and can pass ownership/allowlist logic; require `signer != address(0)` (unchecked-null-return class, tao RUSTSEC-2026-0717, Dec 2026) |
| `EBG-037` | **High** | `ecrecover` signature accepted with no nonce and no deadline/expiry in the file — the same signed payload replays indefinitely; bind a per-signer nonce and expiry into the signed hash (validation-skip class, serde_json RUSTSEC-2026-0649, Dec 2026) |
| `EBG-038` | **High** | `tx.origin == owner` authorization — any contract the owner is tricked into calling can relay and pass (phishing relay); authorize on `msg.sender` (identity-validation class, url RUSTSEC-2026-0592 origin parsing, Dec 2026) |
| `EBG-039` | **Medium** | Push-payment loop with `require(success)` on a value call — one recipient whose fallback reverts blocks payment to everyone; use pull payments or credit-and-continue (single-message DoS class, zbus RUSTSEC-2026-0724, Dec 2026) |
| `EBG-040` | **Medium** | Exact-length calldata/message check (`data.length == N`) — a sender appending a new field is rejected and the channel cut off; check a minimum length and ignore unknown trailing fields (unknown-field strictness DoS class, zbus RUSTSEC-2026-0724, Dec 2026) |
| `EBG-041` | **Medium** | Unescaped variable spliced into an HTTP header/response string (`string.concat("...\\r\\nLocation: ", target)`) — CR/LF in the value injects headers / splits the response; reject or escape CR/LF first (header-injection class, tiny_http RUSTSEC-2026-0729/-0730, Dec 2026) |
| `EBG-042` | **Medium** | Memory allocation sized by an uncapped untrusted length (`new bytes(n)` / `new T[](n)`, no `require(n <= cap)`) — tiny input amplifies into huge memory / out-of-gas; cap the length first (untrusted-data memory-amplification class, zvariant RUSTSEC-2026-0741 / zbus RUSTSEC-2026-0740, Dec 2026) |
| `EBG-043` | **Medium** | String/bytes concatenation inside a loop with no total-length cap (accumulator recopied every iteration — quadratic memory/gas, many small parts exhaust memory; pre-size a buffer or cap length) (named-string memory-exhaustion class, fulgur RUSTSEC-2026-0747, Dec 2026) |
| `EBG-044` | **Medium** | Reentrancy lock released only inside the success branch of an external call (`if (ok) { locked = false; }`) — one failed callee leaves it locked forever and guarded functions deadlock permanently; unlock unconditionally before checking the result (lock-held-while-waiting deadlock class, zbus RUSTSEC-2026-0752, Jan 2027) |

`RULES.md` documents 14 further rule ideas (EVM-009/010/011/013/014/016/018/
019/021/022/024/025/028/029) as **future work — not implemented, not counted**.

## 🚀 Quick Start

Install from git (not yet on PyPI):

```bash
pip install git+https://github.com/myhubstat/evm-bounty-guard.git
evm-guard path/to/contracts/
evm-guard path/to/contracts/ --json
```

Or run it straight from a checkout — zero dependencies, Python 3.9+:

```bash
python evm_guard.py path/to/contracts/
python evm_guard.py path/to/contracts/ --format markdown
python evm_guard.py path/to/contracts/ --json
python3 -m unittest discover -s tests   # run the detector tests
```

## 💳 Sponsorship & Bounty Settlement Rails

- **Base / Ethereum / Arbitrum / Optimism / Polygon / BSC (`USDC` / `USDT` / `ETH`):** `0x669fBa588D75577610459a2577eabdbbBa080e4A`
- **Tron Network (`USDT-TRC20`):** `TMbSRkXiuURMnMAvHp6p7Fpr5BrzU3YMDB`
