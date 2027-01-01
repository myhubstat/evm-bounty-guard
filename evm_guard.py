#!/usr/bin/env python3
"""evm-bounty-guard v1.30.0: Static security scanner for Solidity smart contracts.

44 implemented detectors (EBG-001..EBG-044). Every detector has a
vulnerable and a fixed fixture under tests/fixtures/ and is covered by
tests/test_evm_guard.py. Detectors are regex / file-level heuristics, not
an AST analysis -- findings are leads to verify by hand, and each title
says what to check. The remaining EVM-009/010/011/013/014/016/018/019/
021/022/024/025/028/029 entries in RULES.md are documented future work,
NOT implemented detectors, and are not counted in the total above.
"""
import argparse
import json
import pathlib
import re
import sys
from dataclasses import asdict, dataclass


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    title: str
    snippet: str


# ---------------------------------------------------------------------------
# Pattern detectors: one finding per regex match.
# ---------------------------------------------------------------------------
RULES = [
    ("EBG-001", "CRITICAL", "ERC-223 tokenReceived callback without nonReentrant modifier",
     re.compile(r"function\s+tokenReceived\s*\([^)]*\)\s*(?:external|public)(?![^{]*nonReentrant)")),
    ("EBG-002", "HIGH", "Low-level .call() without return-data boolean decoding check",
     re.compile(r"\.call\s*\(\s*abi\.encodeWithSelector\s*\([^)]*transfer")),
    ("EBG-003", "HIGH", "Public/external sweep or rescue function without access control",
     re.compile(r"function\s+(?:sweepToken|rescueERC20|unwrapWETH9)\s*\([^)]*\)\s*(?:external|public)(?![^{]*only)")),
    ("EBG-004", "MEDIUM", "Hardcoded POOL_INIT_CODE_HASH constant (verify against deployed factory)",
     re.compile(r"POOL_INIT_CODE_HASH\s*=\s*0x[0-9a-fA-F]{64}")),
    # EBG-005 is body-aware (see scan_file): an external collect()/withdraw()
    # is only flagged when its body never checks the recipient against
    # address(0). The regex below only locates candidate functions.
    ("EBG-006", "HIGH", "tx.origin used for authentication (breaks under EIP-7702 delegation)",
     re.compile(r"tx\.origin\s*(?:==|!=)\s*msg\.sender|msg\.sender\s*(?:==|!=)\s*tx\.origin")),
    ("EBG-011", "MEDIUM", "collectProtocol called with hardcoded 300k gas cap (lazy CREATE2 wrapper deploy can OOG)",
     re.compile(r"collectProtocol\s*\{[^}]*gas\s*:\s*300_?000")),
    ("EBG-014", "MEDIUM", "Quote wrapper checks retdata.length >= 32 instead of == 32 (short return data accepted as a quote)",
     re.compile(r"retdata\.length\s*>=\s*32")),
]

# ---------------------------------------------------------------------------
# File-level detectors: fire at most once per file, when a trigger pattern
# is present and its expected guard is absent from the same file.
# (rule_id, severity, title, trigger, guard, anchor_for_line_number)
# ---------------------------------------------------------------------------
FILE_RULES = [
    ("EBG-007", "HIGH",
     "ecrecover used without an s-malleability guard (check s <= secp256k1n/2 and v in {27,28})",
     re.compile(r"\becrecover\s*\("),
     re.compile(r"SECP256K1|halfOrder|0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0|s\s*<=|uint256\(s\)\s*>|ECDSA\.recover", re.IGNORECASE),
     re.compile(r"\becrecover\s*\(")),
    ("EBG-008", "MEDIUM",
     "UUPSUpgradeable implementation without _disableInitializers() in the constructor",
     re.compile(r"\bUUPSUpgradeable\b"),
     re.compile(r"_disableInitializers\s*\("),
     re.compile(r"\bUUPSUpgradeable\b")),
    ("EBG-009", "MEDIUM",
     "Merkle leaf hashed once with keccak256(abi.encodePacked(account, amount)) -- verify it is double-hashed",
     re.compile(r"keccak256\s*\(\s*abi\.encodePacked\s*\([^)]*\b(?:account|leaf|amount)\b"),
     re.compile(r"bytes\.concat\s*\(\s*keccak256|keccak256\s*\(\s*bytes\.concat|keccak256\s*\(\s*abi\.encode\s*\(\s*keccak256"),
     re.compile(r"keccak256\s*\(\s*abi\.encodePacked\s*\(")),
    ("EBG-010", "HIGH",
     "Chainlink latestRoundData used without checking updatedAt (stale-price risk)",
     re.compile(r"latestRoundData\s*\("),
     re.compile(r"\bupdatedAt\b"),
     re.compile(r"latestRoundData\s*\(")),
    ("EBG-012", "MEDIUM",
     "DOMAIN_SEPARATOR cached as immutable without a block.chainid recompute (stale after a hard fork)",
     re.compile(r"DOMAIN_SEPARATOR[^;]*\bimmutable\b|\bimmutable\b[^;]*DOMAIN_SEPARATOR"),
     re.compile(r"block\.chainid"),
     re.compile(r"DOMAIN_SEPARATOR")),
    ("EBG-013", "HIGH",
     "onFlashLoan does not verify initiator == address(this) (verify msg.sender == pool AND initiator)",
     re.compile(r"function\s+onFlashLoan\s*\("),
     re.compile(r"initiator\s*=="),
     re.compile(r"function\s+onFlashLoan\s*\(")),
    ("EBG-015", "MEDIUM",
     "Quote branch keys on zeroForOne without exactInput -- verify exact-output direction (Dex223 F-01 pattern)",
     re.compile(r"if\s*\(\s*zeroForOne\s*\)"),
     re.compile(r"\bexactInput\b"),
     re.compile(r"if\s*\(\s*zeroForOne\s*\)")),
]


def _function_body(text: str, start: int) -> str:
    """Return the brace-delimited body starting at/after `start` (best effort)."""
    open_brace = text.find("{", start)
    if open_brace < 0:
        return ""
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace:i + 1]
    return text[open_brace:]


def scan_file(path: pathlib.Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    findings: list[Finding] = []
    for rule_id, sev, title, pat in RULES:
        for m in pat.finditer(text):
            # EBG-002: the low-level call is safe when its return data is
            # decoded as a bool nearby (e.g. Router._safeTransfer requires
            # success && (data.length == 0 || abi.decode(data, (bool)))).
            if rule_id == "EBG-002" and "abi.decode" in text[m.start():m.start() + 300]:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = m.group(0).strip().replace("\n", " ")[:120]
            findings.append(Finding(rule_id, sev, str(path), line_no, title, snippet))
    # EBG-005 (body-aware): an external collect()/withdraw() that takes an
    # address recipient is only flagged when its body never checks that
    # recipient against address(0). Interface declarations (no body) and
    # withdraw(uint256 tokenId) style functions with no address parameter
    # are not flagged.
    for m in re.finditer(
        r"function\s+(?:collect|withdraw)\s*\([^)]*address[^)]*\)\s*external", text
    ):
        body = _function_body(text, m.start())
        if body and "address(0)" not in body:
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-005", severity="MEDIUM", file=str(path),
                line=line_no,
                title="collect()/withdraw() body never checks recipient != address(0)",
                snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-016 (body-aware): a for loop that writes into a mapping keyed by
    # an array element (e.g. amounts[entries[i].account] = ...) without any
    # duplicate guard. A second entry with the same key silently overwrites
    # the first (last wins) -- the same hazard as Tari-ootle parse_blobs,
    # which accepted duplicate blob names until Nov 2026.
    for m in re.finditer(r"\bfor\s*\(", text):
        body = _function_body(text, m.start())
        if not body:
            continue
        write = re.search(
            r"\b\w+\s*\[\s*\w+\s*\[\s*\w+\s*\]\s*(?:\.\s*\w+\s*)?\]\s*=", body
        )
        if not write:
            continue
        if re.search(
            r"duplicate|already|\bseen\s*\[|require\s*\([^)]*==\s*(?:0|address\(0\))",
            body,
            re.IGNORECASE,
        ):
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        findings.append(Finding(
            rule_id="EBG-016", severity="MEDIUM", file=str(path),
            line=line_no,
            title="Loop writes mapping keyed by array element without a duplicate guard (later entry silently overwrites)",
            snippet=write.group(0).strip().replace("\n", " ")[:120]))
    # EBG-017 (body-aware): a guard (lock / pause / CPI / allowlist /
    # timelock) that is skipped when the destination is the owner or
    # authority -- the privileged carve-out that let Token-2022's CPI
    # guard be bypassed (solana-program/token-2022 #1687, Nov 2026):
    # closing to the owner was allowed inside a CPI, and a malicious
    # program holding the owner's signature could then CPI into the
    # system program and take the lamports. Either form fires:
    #   require(!locked || to == owner, ...)   (guard OR owner-dest)
    #   if (to != owner) { require(!locked, ...); }  (guard only for
    #   non-owner destinations)
    for m in re.finditer(r"\bfunction\s+\w+\s*\(", text):
        body = _function_body(text, m.start())
        if not body:
            continue
        hit = re.search(
            r"require\s*\([^;{]*\b(?:locked|paused|guard|allowlist|timelock|inCpi|cpiLocked)\b[^;{]*\|\|\s*(?:to|recipient|destination)\s*==\s*(?:owner|authority|msg\.sender)",
            body,
        )
        if not hit:
            hit = re.search(
                r"if\s*\(\s*(?:to|recipient|destination)\s*!=\s*(?:owner|authority|msg\.sender)\s*\)\s*\{[^}]*require\s*\([^)]*(?:locked|paused|guard|allowlist|timelock|inCpi|cpiLocked)",
                body,
            )
        if hit:
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-017", severity="HIGH", file=str(path),
                line=line_no,
                title="Guard skipped when destination is owner/authority (privileged carve-out) -- verify the guard applies regardless of destination (Token-2022 CPI-guard #1687 pattern)",
                snippet=hit.group(0).strip().replace("\n", " ")[:120]))
    # EBG-018 (body-aware): delegatecall to a caller-supplied address
    # parameter with no allowlist / trusted-implementation check in the
    # body. delegatecall runs the target's code against this contract's
    # storage and balance, so an untrusted target is a complete storage-
    # isolation breach -- the EVM analogue of sharing one storage bucket
    # between private traces and security reports (SlopDotCash #4048,
    # Dec 2026): one credential / one call reaches everything. A fixed
    # immutable implementation, or require(target == trusted) /
    # require(allowlist[target]), does not fire.
    for m in re.finditer(r"\bfunction\s+\w+\s*\(([^)]*)\)", text):
        params = m.group(1)
        addr_params = re.findall(r"\baddress\s+(?:payable\s+)?(\w+)", params)
        if not addr_params:
            continue
        body = _function_body(text, m.start())
        if not body or ".delegatecall" not in body:
            continue
        for name in addr_params:
            hit = re.search(rf"\b{name}\s*\.\s*delegatecall\s*\(", body)
            if not hit:
                continue
            if re.search(rf"require\s*\([^)]*\b{name}\s*==|require\s*\([^)]*\[\s*{name}\s*\]|\b{name}\s*==\s*\w*(?:impl|trusted|implementation)", body, re.IGNORECASE):
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-018", severity="CRITICAL", file=str(path),
                line=line_no,
                title="delegatecall to caller-supplied address without allowlist/trusted-implementation check (target code runs against this contract's storage -- storage-isolation breach)",
                snippet=hit.group(0).strip().replace("\n", " ")[:120]))

    # EBG-019: keccak256(abi.encodePacked(...)) over two or more dynamic
    # values (string / bytes / array parameters). Packed encoding writes
    # no length prefix, so the field boundary is attacker-controlled:
    # ("ab", "c") and ("a", "bc") hash identically. Same hazard class as
    # serde_json RawValue deserialization skipping JSON validation
    # (RUSTSEC-2026-0649, Dec 2026): unvalidated embedded data lets the
    # caller shift structure boundaries. abi.encode (length-prefixed)
    # does not fire; a single dynamic value does not fire.
    dynamic_names = set(re.findall(
        r"\b(?:string|bytes)(?:\s+(?:memory|calldata|storage))?\s+(\w+)", text))
    dynamic_names |= set(re.findall(r"\b\w+\[\](?:\s+(?:memory|calldata|storage))?\s+(\w+)", text))
    for m in re.finditer(r"keccak256\s*\(\s*abi\.encodePacked\s*\(", text):
        # Extract the encodePacked argument list (paren-balanced).
        start = m.end(); depth = 1; i = start
        while i < len(text) and depth:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        args, depth, cur = [], 0, ""
        for ch in text[start:i - 1]:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                args.append(cur); cur = ""
            else:
                cur += ch
        if cur.strip():
            args.append(cur)
        dynamic_args = [a for a in args
                        if re.search(r"\b(?:string|bytes)\s*\(", a)
                        or any(re.search(rf"\b{re.escape(n)}\b", a) for n in dynamic_names)]
        if len(dynamic_args) >= 2:
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-019", severity="HIGH", file=str(path),
                line=line_no,
                title="keccak256(abi.encodePacked(...)) over 2+ dynamic values (string/bytes/array) -- no length prefix, field boundary is attacker-controlled, hash collisions by boundary shifting; use abi.encode",
                snippet=text[m.start():i].strip().replace("\n", " ")[:120]))
    # EBG-020: assembly calldataload/mload assigned straight into a
    # bool/address variable with no masking. The ABI decoder validates
    # bool in {0,1} and cleans address high bits; raw assembly does
    # neither, so a word like 2 or 0x...0100 lands in a bool with dirty
    # bits and `flag == true` can disagree with truthiness on the same
    # input. Same hazard class as serde_json deserializing a bool map
    # key into undefined behaviour on non-ASCII input
    # (RUSTSEC-2026-0659, Dec 2026): an unvalidated deserialized bool.
    # and(load, 1) / and(load, 0xff..ff) masking does not fire.
    narrow_names = set(re.findall(r"\b(?:bool|address)\s+(?:payable\s+)?(\w+)", text))
    for m in re.finditer(r"assembly\s*\{", text):
        start = m.end(); depth = 1; i = start
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        block = text[start:i - 1]
        for name in narrow_names:
            hit = re.search(
                rf"\b{name}\s*:=\s*(?:calldataload|mload)\s*\(", block)
            if not hit:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-020", severity="MEDIUM", file=str(path),
                line=line_no,
                title="assembly calldataload/mload into bool/address without masking (dirty high bits -- ABI decoder validation bypassed; mask with and(load, 1) / and(load, 0xff..ff))",
                snippet=hit.group(0).strip().replace("\n", " ")[:120]))
    # EBG-021: unchecked { } arithmetic on share/asset accounting
    # variables (totalShares, totalAssets, balanceOf[...], totalSupply,
    # reserves). unchecked disables Solidity 0.8 overflow/underflow
    # checks, so a deposit or withdrawal near the uint256 boundary wraps
    # the accounting instead of reverting and corrupts every later
    # convertToAssets / convertToShares price. Same hazard class as the
    # serde_json RUSTSEC-2026-0649/0650/0659 cluster (Dec 2026): a
    # validation layer switched off on attacker-influenced values.
    # unchecked loop counters (++i) and checked accounting do not fire.
    for m in re.finditer(r"\bunchecked\s*\{", text):
        body = _function_body(text, m.start())
        if not body:
            continue
        hit = re.search(
            r"\b(?:totalShares|totalAssets|totalSupply|totalDebt|reserve\w*|shares|assets)"
            r"\s*(?:\+=|-=|\*=)|"
            r"\bbalanceOf\s*\[[^\]]*\]\s*(?:\+=|-=)",
            body,
        )
        if hit:
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="EBG-021", severity="HIGH", file=str(path),
                line=line_no,
                title="unchecked arithmetic on share/asset accounting (overflow wraps instead of reverting -- verify bounds or move accounting out of unchecked)",
                snippet=hit.group(0).strip().replace("\n", " ")[:120]))
    # EBG-022: unescaped variable spliced into a JSON string literal
    # (tokenURI / metadata built with abi.encodePacked or string.concat
    # around '{"name":"' fragments). A value containing a quote breaks
    # out of its field and injects attacker-chosen JSON keys that
    # marketplaces/indexers trust. Same injection hazard class as the
    # lettre RUSTSEC-2026-0668/0669 cluster (Dec 2026): CR/LF in header
    # names / SMTP arguments escaping their field. Values passed
    # through an escapeJSON-style helper do not fire.
    if not re.search(r"\bescape\w*\s*\(", text):
        for m in re.finditer(
                r"(?:abi\.encodePacked|string\.concat)\s*\(([^;]*?)\)\s*\)?\s*;",
                text, re.S):
            args = m.group(1)
            if '{"' not in args and '":"' not in args and '": "' not in args:
                continue
            # A bare identifier argument next to the JSON literal is the
            # unescaped splice; literals / numbers / calls are not.
            parts = [p.strip() for p in args.split(",")]
            if any(re.fullmatch(r"[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])?", p)
                   for p in parts):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(Finding(
                    rule_id="EBG-022", severity="MEDIUM", file=str(path),
                    line=line_no,
                    title="unescaped variable spliced into JSON metadata string (quote in value injects attacker-chosen JSON keys -- escape quotes/backslashes/control chars first)",
                    snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-023: Merkle multi-proof verifier reuses a cached inner-node
    # hash without comparing it to the hash derived from the current
    # opening. All openings share the root node, so once one opening
    # verifies, later leaves are accepted unchecked. Same soundness
    # bug as ark-crypto-primitives MultiPath::verify
    # (RUSTSEC-2026-0664, Dec 2026). A verifier that computes the node
    # hash and requires it to equal the cached value does not fire.
    if re.search(r"\bmulti\w*[Pp]roof|\bverifyMulti", text):
        cache_hit = re.search(
            r"\b(\w+)\s*=\s*(cache|memo|seen|computedNodes)\s*\[", text)
        compared = re.search(
            r"==\s*(?:cache|memo|seen|computedNodes)\s*\[|"
            r"\b(?:cache|memo|seen|computedNodes)\s*\[[^\]]*\]\s*==", text)
        if cache_hit and not compared:
            line_no = text.count("\n", 0, cache_hit.start()) + 1
            findings.append(Finding(
                rule_id="EBG-023", severity="CRITICAL", file=str(path),
                line=line_no,
                title="Merkle multi-proof cache reuse without comparison (cached node hash trusted, later openings unverified -- compute node hash and require equality with cache)",
                snippet=cache_hit.group(0).strip().replace("\n", " ")[:120]))
    # EBG-024: caller-supplied string spliced into a metadata/file path
    # (string.concat / abi.encodePacked with a "/" or URI literal and a
    # bare identifier) without rejecting ".." / "/" segments -- the
    # value escapes the base path (lettre FileTransport::read path
    # traversal, RUSTSEC-2026-0665, Dec 2026). A file that checks the
    # segment for "/" / ".." before splicing does not fire.
    if not re.search(r'!=\s*"/"|!=\s*"\\\\"|"\.\."\s*(?:==|!=)|contains\([^)]*"/"', text):
        for m in re.finditer(
                r"(?:string\.concat|abi\.encodePacked)\s*\(([^;]*?)\)\s*;",
                text, re.S):
            args = m.group(1)
            if '"/"' not in args and "baseURI" not in args and "uri" not in args.lower():
                continue
            parts = [q.strip() for q in args.split(",")]
            if any(re.fullmatch(r"[A-Za-z_]\w*", q) and q not in ("baseURI",)
                   for q in parts):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(Finding(
                    rule_id="EBG-024", severity="MEDIUM", file=str(path),
                    line=line_no,
                    title="caller-supplied segment spliced into metadata path without traversal check ('../' escapes baseURI -- reject '/' and '..' segments first)",
                    snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-025: a function that calls itself (recursive descent over
    # nested, caller-supplied structure -- nested bytes / multicall
    # payloads / Merkle openings) with no depth bound in the file.
    # Attacker-crafted nesting recurses until the call stack / gas is
    # exhausted, bricking the entry point for honest payloads too.
    # Same hazard class as serde_json parsing Value from untrusted
    # input overflowing the stack (RUSTSEC-2026-0650, Dec 2026).
    # A depth/maxDepth bound checked before recursing does not fire.
    if not re.search(r"\b(?:depth|maxDepth|MAX_DEPTH)\b[^;\n]*(?:<|<=|>)|require\s*\([^)]*\bdepth\b", text):
        for fm in re.finditer(r"function\s+(\w+)\s*\(", text):
            name = fm.group(1)
            # Body span via brace matching from the first '{' after the
            # declaration; only a call inside its own body is recursion
            # (a helper called from another function is not).
            brace = text.find("{", fm.end())
            if brace == -1 or ";" in text[fm.end():brace]:
                continue  # interface / bodyless declaration
            depth_b, end = 0, len(text)
            for i in range(brace, len(text)):
                if text[i] == "{":
                    depth_b += 1
                elif text[i] == "}":
                    depth_b -= 1
                    if depth_b == 0:
                        end = i
                        break
            calls = [c for c in re.finditer(rf"\b{re.escape(name)}\s*\(", text)
                     if brace < c.start() < end]
            if calls:
                line_no = text.count("\n", 0, calls[0].start()) + 1
                findings.append(Finding(
                    rule_id="EBG-025", severity="MEDIUM", file=str(path),
                    line=line_no,
                    title="recursive function with no depth bound (attacker-crafted nesting exhausts stack/gas -- thread a depth counter and require depth < MAX_DEPTH)",
                    snippet=calls[0].group(0).strip()[:120]))
                break
    # EBG-026: assembly copies the FULL returndata of an external call
    # (returndatacopy(..., returndatasize())) with no size cap. The callee
    # controls returndatasize, so a hostile/buggy target returns megabytes
    # and memory-expansion gas griefs/bricks the caller (returndata bomb).
    # Same untrusted-input resource-exhaustion class as serde_json parsing
    # Value from untrusted input (RUSTSEC-2026-0650, Dec 2026). A cap check
    # on returndatasize() before copying does not fire.
    if not re.search(r"returndatasize\s*\(\s*\)\s*(?:<=|<)|MAX_RETURNDATA|require\s*\([^)]*returndatasize", text):
        m = re.search(r"returndatacopy\s*\([^;]*returndatasize\s*\(\s*\)", text)
        if m:
            findings.append(Finding(
                rule_id="EBG-026", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, m.start()) + 1,
                title="unbounded returndatacopy of full returndatasize() (callee-controlled size = returndata bomb; cap returndatasize before copying)",
                snippet=m.group(0).strip()[:120]))
    # EBG-027: low-level call result decoded without checking the success
    # flag: (bool ok, bytes memory data) = target.call(...); abi.decode(data)
    # with no require(ok). On failure data is revert/error bytes, so decoding
    # it as a trusted return value skips validation of untrusted bytes --
    # same class as serde_json RawValue deserialization skipping JSON
    # validation (RUSTSEC-2026-0649, Dec 2026). A require(ok) / if (!ok)
    # check before decoding does not fire.
    m = re.search(r"\(\s*bool\s+(\w+)\s*,\s*bytes\s+memory\s+(\w+)\s*\)\s*=\s*[^;]*\.call\s*\(", text)
    if m and not re.search(r"require\s*\(\s*" + m.group(1) + r"\b|if\s*\(\s*!\s*" + m.group(1) + r"\b", text):
        d = re.search(r"abi\.decode\s*\(\s*" + m.group(2) + r"\b", text)
        if d:
            findings.append(Finding(
                rule_id="EBG-027", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, d.start()) + 1,
                title="abi.decode of low-level call returndata without checking call success flag (revert bytes decoded as trusted value; require(ok) before decoding)",
                snippet=d.group(0).strip()[:120]))
    # EBG-028: deposit credits shares/tokens for the REQUESTED amount
    # after transferFrom, without measuring the actual balance delta.
    # Fee-on-transfer / rebasing tokens deliver less than `amount`, so
    # shares are minted against assets that never arrived (share-price
    # dilution). Measuring balanceOf(address(this)) before/after and
    # crediting the delta does not fire. Verify what actually arrived,
    # not what was requested -- same completeness discipline as checking
    # every lockfile copy in a dependency bump (Dec 2026).
    m = re.search(r"transferFrom\s*\(\s*msg\.sender\s*,\s*address\(this\)\s*,\s*(\w+)\s*\)", text)
    if m and not re.search(r"balanceOf\s*\(\s*address\(this\)\s*\)", text):
        amt = m.group(1)
        d = re.search(r"(?:_mint|mint)\s*\([^;]*\b" + amt + r"\b|shares\s*(?:\[[^\]]*\])?\s*\+=\s*" + amt + r"\b", text)
        if d:
            findings.append(Finding(
                rule_id="EBG-028", severity="HIGH", file=str(path),
                line=text.count("\n", 0, d.start()) + 1,
                title="Deposit credits shares for requested transferFrom amount without measuring actual balance delta (fee-on-transfer tokens deliver less; credit balanceOf delta)",
                snippet=d.group(0).strip()[:120]))
    # EBG-029: ERC-4626-style share pricing `amount * totalSupply /
    # totalAssets` with no virtual offset / dead shares. A first
    # depositor deposits 1 wei, donates a large amount directly to the
    # vault, and the next depositor's shares round to zero while their
    # assets are captured (share-inflation attack). A virtual offset
    # (totalSupply + 10**decimalsOffset) or locked dead shares does
    # not fire.
    m = re.search(r"\w+\s*\*\s*totalSupply\s*\(\s*\)\s*/\s*totalAssets\s*\(\s*\)", text)
    if m and not re.search(r"decimalsOffset|virtual|DEAD|deadShares|MINIMUM_SHARES|totalSupply\s*\(\s*\)\s*\+", text, re.I):
        findings.append(Finding(
            rule_id="EBG-029", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="Share pricing amount*totalSupply()/totalAssets() with no virtual offset or dead shares (first-depositor share-inflation: donate to round next depositor to zero)",
            snippet=m.group(0).strip()[:120]))
    # EBG-030: AMM spot price taken straight from pool reserves
    # (`getReserves()` then reserve1/reserve0) with no TWAP / oracle
    # check. Reserves are movable inside one transaction (flash loan
    # + swap), so any valuation, collateral or mint priced off the
    # spot ratio can be manipulated atomically. A TWAP (observe /
    # consult / cumulative price) or Chainlink check does not fire.
    m = re.search(r"getReserves\s*\(\s*\)", text)
    if m and re.search(r"reserve\w*\)?\s*\*[^;]*/\s*(?:uint\d+\()?reserve|reserve1\)?\s*/\s*(?:uint\d+\()?reserve0|reserve0\)?\s*/\s*(?:uint\d+\()?reserve1", text) and not re.search(r"twap|observe\s*\(|consult\s*\(|priceCumulative|latestRoundData", text, re.I):
        findings.append(Finding(
            rule_id="EBG-030", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="AMM spot price from getReserves() reserve ratio with no TWAP/oracle (flash-loan movable in one tx; price off a TWAP or Chainlink)",
            snippet=m.group(0).strip()[:120]))
    # EBG-031: AMM swap with amountOutMin hard-coded to 0 (and often
    # deadline = block.timestamp). Zero minimum-out accepts any
    # execution price, so a sandwich / pool manipulation in the same
    # block extracts the full slippage. A computed min-out from a
    # quote/TWAP with a caller deadline does not fire.
    m = re.search(r"swap\w*\s*\([^;]*?,\s*0\s*,", text, re.S)
    if m:
        findings.append(Finding(
            rule_id="EBG-031", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="AMM swap with amountOutMin = 0 (no slippage protection; sandwichable for full value, pass a quote-derived min-out and a real deadline)",
            snippet=m.group(0).strip()[:120]))
    # EBG-032: ERC20 transfer/transferFrom return value ignored.
    # Non-reverting tokens report failure only via the bool; a bare
    # statement call credits the transfer as done anyway.
    # require(...) / SafeERC20 safeTransfer does not fire.
    m = re.search(r"^[ \t]*[\w.\[\]]+\.(?:transfer|transferFrom)\s*\([^;]*\);", text, re.M)
    if m:
        findings.append(Finding(
            rule_id="EBG-032", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="ERC20 transfer/transferFrom return value ignored (false-returning tokens fail silently while accounting credits the transfer; use SafeERC20 or require the bool)",
            snippet=m.group(0).strip()[:120]))
    # EBG-033: ERC20 approve() allowance-change race. Setting a
    # nonzero allowance over an existing nonzero allowance lets the
    # spender front-run and spend both the old and new amounts.
    # increaseAllowance/decreaseAllowance, or resetting to 0 first,
    # does not fire.
    m = re.search(r"\.(?:approve)\s*\([^;]*\)", text)
    if m and "increaseAllowance" not in text and "decreaseAllowance" not in text \
            and not re.search(r"\.approve\s*\([^,;]+,\s*0\s*\)", text):
        findings.append(Finding(
            rule_id="EBG-033", severity="MEDIUM", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="ERC20 approve() without zero-reset or increaseAllowance (allowance-change race: spender can front-run and spend old + new allowance)",
            snippet=m.group(0).strip()[:120]))
    # EBG-034: payable multicall + delegatecall to self reuses
    # msg.value in every subcall -- nested entry sees the full
    # original value each time, so one payment is credited N times.
    # A non-payable multicall, or one that never reads msg.value,
    # does not fire. (Nested-entry hazard class, wasmtime
    # RUSTSEC-2026-0691, Dec 2026.)
    m = re.search(r"function\s+multicall\b[^;{]*\bpayable\b", text)
    if m and "delegatecall" in text and "msg.value" in text:
        findings.append(Finding(
            rule_id="EBG-034", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="Payable multicall with delegatecall reuses msg.value in every subcall (one payment credited multiple times; make multicall non-payable or account value per subcall)",
            snippet=m.group(0).strip()[:120]))
    # EBG-035: user-controlled metadata URI (image / animation_url /
    # tokenURI) stored or returned with no scheme allowlist -- a
    # javascript: or data:text/html value is an XSS payload for every
    # marketplace / wallet that renders it. A file that checks an
    # ipfs:// or https:// prefix does not fire. (URI-scheme XSS class,
    # ammonia RUSTSEC-2026-0716, Dec 2026.)
    m = re.search(r"function\s+set\w*(?:[Uu]ri|[Uu]rl|[Ii]mage)\w*\s*\([^)]*string\b", text)
    if m and "ipfs://" not in text and "https://" not in text:
        findings.append(Finding(
            rule_id="EBG-035", severity="MEDIUM", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="User-controlled metadata URI set with no scheme allowlist (javascript:/data:text/html XSS in renderers; require an ipfs:// or https:// prefix)",
            snippet=m.group(0).strip()[:120]))
    # EBG-036: ecrecover result assigned and trusted with no
    # address(0) check -- ecrecover returns the zero address on an
    # invalid signature (the EVM null return), so a stored/compared
    # signer can silently be address(0) and pass allowlist or
    # ownership logic keyed on it. Distinct from EBG-007
    # (s-malleability). (Unchecked-null-return class, tao
    # RUSTSEC-2026-0717, Dec 2026.)
    m = re.search(r"address\s+\w+\s*=\s*ecrecover\s*\(", text)
    if m and "address(0)" not in text:
        findings.append(Finding(
            rule_id="EBG-036", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="ecrecover result trusted with no address(0) check (invalid signature returns the zero address; require signer != address(0))",
            snippet=m.group(0).strip()[:120]))
    # EBG-037: ecrecover signature accepted with no nonce and no
    # deadline/expiry anywhere in the file -- the same signed payload
    # can be replayed indefinitely (and across deployments sharing
    # the signer). Distinct from EBG-007 (s-malleability) and
    # EBG-036 (zero-address). (Validation-skip class, serde_json
    # RUSTSEC-2026-0649, Dec 2026.)
    m = re.search(r"ecrecover\s*\(", text)
    if m and "nonce" not in text.lower() and "deadline" not in text.lower() and "expiry" not in text.lower():
        findings.append(Finding(
            rule_id="EBG-037", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="ecrecover signature accepted with no nonce or deadline (replayable indefinitely; bind a per-signer nonce and expiry into the signed hash)",
            snippet=m.group(0).strip()[:120]))
    # EBG-038: tx.origin compared against an owner/admin identity
    # for authorization. tx.origin is the EOA that started the
    # transaction, so any contract the owner is tricked into calling
    # can relay the call and pass the check (phishing relay).
    # Distinct from EBG-006 (tx.origin == msg.sender EIP-7702 guard).
    # (Identity-validation class, url RUSTSEC-2026-0592 origin
    # parsing, Dec 2026.)
    m = re.search(r"tx\.origin\s*==\s*(owner|admin|_owner|governance|authority)\b"
                  r"|\b(owner|admin|_owner|governance|authority)\s*==\s*tx\.origin", text)
    if m:
        findings.append(Finding(
            rule_id="EBG-038", severity="HIGH", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="tx.origin used for owner/admin authorization (phishing-relay: any contract the owner calls can pass; authorize on msg.sender instead)",
            snippet=m.group(0).strip()[:120]))
    # EBG-039: push-payment loop where one failing recipient reverts
    # the whole batch (require(success) on a value call inside a for
    # loop). A single recipient whose fallback reverts / runs out of
    # gas blocks payment to everyone - one bad message cuts off the
    # whole channel. Use pull payments, or record a credit and
    # continue on failure. (Single-message DoS class, zbus
    # RUSTSEC-2026-0724 unknown-header-field disconnect, Dec 2026.)
    m = None
    for lm in re.finditer(r"for\s*\([^)]*\)\s*\{", text):
        depth, i = 1, lm.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0); i += 1
        body = text[lm.end():i - 1]
        if ".call{value:" in body.replace(" ", ""):
            rm = re.search(r"require\s*\(\s*(success|ok|sent)\b", body)
            if rm:
                m = rm; m_start = lm.end() + rm.start(); break
    if m:
        if True:
            findings.append(Finding(
                rule_id="EBG-039", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, m_start) + 1,
                title="Push-payment loop reverts whole batch on one failing recipient (single bad fallback DoSes everyone; use pull payments or credit-and-continue)",
                snippet=m.group(0).strip()[:120]))
    # EBG-040: exact-length calldata / message check
    # (require(msg.data.length == N), data.length != N revert). A peer
    # that appends a new field - the forward-compatible way message
    # formats evolve - is rejected outright, so one upgraded sender
    # cuts the channel off instead of the unknown trailing field being
    # ignored. Check a minimum length and ignore trailing data.
    # (Unknown-field strictness DoS class, zbus RUSTSEC-2026-0724
    # unknown-header-field disconnect, patched 5.19.1/6.9.0, Dec 2026.)
    m = re.search(r"\b(?:msg\.data|calldata|data|message|payload)\.length\s*(?:==|!=)\s*[1-9]\d*", text)
    if m:
        findings.append(Finding(
            rule_id="EBG-040", severity="MEDIUM", file=str(path),
            line=text.count("\n", 0, m.start()) + 1,
            title="Exact-length calldata/message check rejects appended fields (unknown trailing field should be ignored, not cut the channel; check minimum length instead)",
            snippet=m.group(0).strip()[:120]))
    # EBG-041: CRLF header injection - a bare variable spliced into an
    # HTTP header / response string built with string.concat or
    # abi.encodePacked around a "\r\n" literal (CCIP-Read gateway /
    # offchain response builders). A value containing CR/LF breaks out
    # of its header and injects attacker-chosen headers or splits the
    # response. Reject/escape CR and LF in the value first. Values
    # passed through an escape/sanitize helper do not fire.
    # (Header-injection class, tiny_http RUSTSEC-2026-0729/-0730,
    # patched 0.12.2, Dec 2026.)
    if not re.search(r"\b(?:escape|sanitize)\w*\s*\(", text):
        for m in re.finditer(
                r"(?:abi\.encodePacked|string\.concat)\s*\(([^;]*?)\)\s*\)?\s*;",
                text, re.S):
            args = m.group(1)
            if "\\r\\n" not in args:
                continue
            parts = [q.strip() for q in args.split(",")]
            if any(re.fullmatch(r"[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])?", q)
                   for q in parts):
                findings.append(Finding(
                    rule_id="EBG-041", severity="MEDIUM", file=str(path),
                    line=text.count("\n", 0, m.start()) + 1,
                    title="unescaped variable spliced into HTTP header/response string (CR/LF in value injects headers / splits response -- reject or escape CR/LF first)",
                    snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-042: memory allocation sized by an untrusted length with no
    # cap -- `new bytes(n)` / `new T[](n)` where n is a bare variable
    # and the file has no `require(n <= CAP)` style bound. A huge n
    # forces a memory-expansion blowup (quadratic memory cost) or an
    # out-of-gas revert from a tiny input: small untrusted data
    # amplifying into huge memory. Cap the length before allocating.
    # (Untrusted-data memory-amplification class, zvariant
    # RUSTSEC-2026-0741 / zbus RUSTSEC-2026-0740, patched zvariant
    # 5.15.2 / zbus 5.19.2+6.10.0, Dec 2026.)
    if not re.search(r"require\s*\([^;]*<=", text):
        for m in re.finditer(
                r"new\s+(?:bytes|[A-Za-z_]\w*\[\])\s*\(\s*([A-Za-z_]\w*)\s*\)",
                text):
            findings.append(Finding(
                rule_id="EBG-042", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, m.start()) + 1,
                title="memory allocation sized by uncapped untrusted length (new bytes(n)/new T[](n) with no require(n <= cap) -- tiny input amplifies into huge memory / OOG; cap length first)",
                snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-043: string/bytes concatenation inside a loop with no
    # length cap -- `acc = string.concat(acc, part)` /
    # `abi.encodePacked(acc, ...)` in a for/while body copies the
    # whole accumulator every iteration (quadratic memory/gas), so
    # many small untrusted parts exhaust memory during rendering /
    # metadata building. Pre-size one buffer or cap total length.
    # (Named-string memory-exhaustion class, fulgur
    # RUSTSEC-2026-0747, Dec 2026.)
    if not re.search(r"require\s*\([^;]*length\s*<=", text):
        for m in re.finditer(
                r"\b(?:for|while)\s*\([^)]*\)\s*\{[^}]*?"
                r"(?:string\.concat|bytes\.concat|abi\.encodePacked)\s*\(",
                text, re.S):
            findings.append(Finding(
                rule_id="EBG-043", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, m.start()) + 1,
                title="string/bytes concatenation inside a loop with no total-length cap (accumulator copied every iteration -- quadratic memory/gas, many small parts exhaust memory; pre-size a buffer or cap length)",
                snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # EBG-044: reentrancy lock released only on the success branch
    # of an external call -- `locked = true; target.call(...);
    # if (ok) { locked = false; }` -- one failed/reverting callee
    # leaves the lock set forever and every guarded function
    # deadlocks permanently. Release the lock unconditionally
    # before checking the result. (Lock-held-while-waiting deadlock
    # class, zbus RUSTSEC-2026-0752, Jan 2027.)
    for m in re.finditer(
            r"\b(locked|_locked|entered|_entered)\s*=\s*true\s*;"
            r"[^}]*?\.call\s*(?:\{[^}]*\})?\s*\([^;]*;"
            r"[^}]*?\bif\s*\([^)]*\)\s*\{[^}]*?\1\s*=\s*false\s*;",
            text, re.S):
        if len(re.findall(r"\b" + m.group(1) + r"\s*=\s*false\b", text)) == 1:
            findings.append(Finding(
                rule_id="EBG-044", severity="MEDIUM", file=str(path),
                line=text.count("\n", 0, m.start()) + 1,
                title="reentrancy lock released only inside the success branch of an external call (one failed callee leaves it locked forever -- guarded functions deadlock permanently; unlock unconditionally before checking the result)",
                snippet=m.group(0).strip().replace("\n", " ")[:120]))
    # File-level detectors.
    for rule_id, sev, title, trigger, guard, anchor in FILE_RULES:
        if trigger.search(text) and not guard.search(text):
            m = anchor.search(text)
            line_no = text.count("\n", 0, m.start()) + 1 if m else 1
            snippet = m.group(0).strip().replace("\n", " ")[:120] if m else ""
            findings.append(Finding(rule_id, sev, str(path), line_no, title, snippet))
    return findings


def _markdown(findings: list[Finding], n_files: int) -> str:
    lines = ["# evm-bounty-guard findings", "",
             f"Scanned {n_files} Solidity file(s), found {len(findings)} issue(s).", ""]
    if findings:
        lines += ["| Severity | Rule | Location | Finding |",
                  "|---|---|---|---|"]
        for fd in findings:
            lines.append(f"| {fd.severity} | {fd.rule_id} | {fd.file}:{fd.line} | {fd.title} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Scan Solidity files for DeFi & ERC-20/223 vulnerabilities.")
    ap.add_argument("target", help="File or directory to scan")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--format", choices=["text", "json", "markdown"],
                    default="text", help="Output format (default: text)")
    args = ap.parse_args(argv)
    root = pathlib.Path(args.target)
    files = [root] if root.is_file() else sorted(root.rglob("*.sol"))
    all_findings: list[Finding] = []
    for f in files:
        all_findings.extend(scan_file(f))
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps([asdict(x) for x in all_findings], indent=2))
    elif fmt == "markdown":
        print(_markdown(all_findings, len(files)))
    else:
        for fd in all_findings:
            print(f"[{fd.severity}] {fd.rule_id} {fd.file}:{fd.line} - {fd.title}\n  -> {fd.snippet}")
        print(f"\nScanned {len(files)} Solidity file(s), found {len(all_findings)} issue(s).")


if __name__ == "__main__":
    main()
