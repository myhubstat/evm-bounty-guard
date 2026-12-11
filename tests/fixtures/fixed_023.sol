// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract F {
    bytes32 public root;

    // Fixed: the hash derived from this opening is always computed and
    // compared against the cached node hash before the cache is used.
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
                bytes32 computed = keccak256(abi.encode(hash, proofs[i][j]));
                if (cache[idx] != bytes32(0)) {
                    require(computed == cache[idx], "node mismatch");
                } else {
                    cache[idx] = computed;
                }
                hash = computed;
                idx /= 2;
            }
            if (hash != root) return false;
        }
        return true;
    }
}
