// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract V {
    bytes32 public root;

    // Multi-proof verifier with a node cache: when a node index was
    // already computed for an earlier opening, the cached hash is
    // reused and the hash derived from THIS leaf/siblings is never
    // compared against it. All openings share the root, so after one
    // valid opening every later leaf is accepted (ark-crypto-primitives
    // MultiPath::verify, RUSTSEC-2026-0664).
    function verifyMultiProof(
        bytes32[] calldata leaves,
        bytes32[][] calldata proofs,
        uint256[] calldata indexes
    ) external view returns (bool) {
        bytes32[] memory cache = new bytes32[](64);
        for (uint256 i = 0; i < leaves.length; i++) {
            bytes32 hash = leaves[i];
            uint256 idx = indexes[i];
            for (uint256 j = 0; j < proofs[i].length; j++) {
                if (cache[idx] != bytes32(0)) {
                    hash = cache[idx];
                } else {
                    hash = keccak256(abi.encode(hash, proofs[i][j]));
                    cache[idx] = hash;
                }
                idx /= 2;
            }
            if (hash != root) return false;
        }
        return true;
    }
}
