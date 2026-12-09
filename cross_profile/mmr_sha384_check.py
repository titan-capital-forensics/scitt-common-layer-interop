#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Standalone stdlib-only MMR_SHA384 (COSE -43, 48-byte node) interop check.

Generates a 21-leaf Merkle Mountain Range using SHA-384, verifies inclusion proofs,
verifies consistency proofs across tree sizes (7 -> 21, 16 -> 21), and verifies
rejection when 32-byte SHA-256 digests are mixed into SHA-384 verification.

Usage: python3 -I cross_profile/mmr_sha384_check.py
"""

import hashlib
import json
import sys

COSE_SHA384 = -43
NODE_LEN = 48


def _h_leaf(data: bytes) -> bytes:
    return hashlib.sha384(b"\x00" + data).digest()


def _h_node(left: bytes, right: bytes) -> bytes:
    if len(left) != NODE_LEN or len(right) != NODE_LEN:
        raise ValueError(f"MMR_SHA384 requires {NODE_LEN}-byte nodes")
    return hashlib.sha384(b"\x01" + left + right).digest()


def _bit_length(n: int) -> int:
    return n.bit_length()


def mmr_build(leaves: list[bytes]) -> list[list[bytes]]:
    """Build level-indexed MMR peaks/nodes for n leaves."""
    if not leaves:
        return []
    levels: list[list[bytes]] = [[_h_leaf(x) for x in leaves]]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: list[bytes] = []
        for i in range(0, len(cur) - 1, 2):
            nxt.append(_h_node(cur[i], cur[i + 1]))
        levels.append(nxt)
    return levels


def mmr_peaks(levels: list[list[bytes]], n: int) -> list[bytes]:
    """Return left-to-right peak digests for an n-leaf MMR."""
    peaks: list[bytes] = []
    # Peaks correspond to set bits of n from MSB to LSB
    offset = 0
    for h in range(_bit_length(n) - 1, -1, -1):
        span = 1 << h
        if n & span:
            idx = offset // span
            peaks.append(levels[h][idx])
            offset += span
    return peaks


def mmr_root(peaks: list[bytes]) -> bytes:
    """Bag peaks right-to-left using SHA-384."""
    if not peaks:
        raise ValueError("empty peaks")
    for p in peaks:
        if len(p) != NODE_LEN:
            raise ValueError("non-48-byte peak")
    acc = peaks[-1]
    for p in reversed(peaks[:-1]):
        acc = _h_node(p, acc)
    return acc


def inclusion_proof(levels: list[list[bytes]], n: int, leaf_idx: int) -> tuple[bytes, list[tuple[str, bytes]]]:
    """Return (peak_digest, [(side, sibling_digest), ...]) for leaf_idx in n-leaf MMR."""
    if leaf_idx < 0 or leaf_idx >= n:
        raise ValueError("leaf_idx out of range")
    # Find height of peak containing leaf_idx
    offset = 0
    peak_h = 0
    for h in range(_bit_length(n) - 1, -1, -1):
        span = 1 << h
        if n & span:
            if offset <= leaf_idx < offset + span:
                peak_h = h
                break
            offset += span
    path: list[tuple[str, bytes]] = []
    idx = leaf_idx
    for h in range(peak_h):
        sib = idx ^ 1
        side = "R" if (idx & 1) == 0 else "L"
        path.append((side, levels[h][sib]))
        idx >>= 1
    return levels[peak_h][idx], path


def verify_inclusion(leaf_data: bytes, expected_peak: bytes, path: list[tuple[str, bytes]]) -> bool:
    if len(expected_peak) != NODE_LEN:
        return False
    cur = _h_leaf(leaf_data)
    for side, sib in path:
        if len(sib) != NODE_LEN:
            return False
        cur = _h_node(cur, sib) if side == "R" else _h_node(sib, cur)
    return cur == expected_peak


def verify_prefix_consistency(old_leaves: list[bytes], new_leaves: list[bytes]) -> bool:
    """Verify every peak of old_leaves is preserved as an exact subtree node in new_leaves."""
    if len(old_leaves) > len(new_leaves):
        return False
    old_levels = mmr_build(old_leaves)
    new_levels = mmr_build(new_leaves)
    old_n = len(old_leaves)
    offset = 0
    for h in range(_bit_length(old_n) - 1, -1, -1):
        span = 1 << h
        if old_n & span:
            idx = offset // span
            if old_levels[h][idx] != new_levels[h][idx]:
                return False
            offset += span
    return True


def main() -> int:
    leaves = [f"scitt-mmr-sha384-leaf-{i}".encode("ascii") for i in range(21)]
    levels21 = mmr_build(leaves)
    peaks21 = mmr_peaks(levels21, 21)
    root21 = mmr_root(peaks21)

    checks = []

    def check(ok: bool, label: str) -> None:
        checks.append((ok, label))

    check(len(root21) == NODE_LEN, "21-leaf MMR_SHA384 root is 48 bytes")
    check(len(peaks21) == 3, "21 = 16 + 4 + 1 -> exactly 3 peaks")

    for leaf_idx in (0, 7, 15, 16, 19, 20):
        peak, path = inclusion_proof(levels21, 21, leaf_idx)
        check(
            verify_inclusion(leaves[leaf_idx], peak, path) and peak in peaks21,
            f"inclusion proof verified for leaf {leaf_idx}",
        )

    # Consistency across 7 -> 21 and 16 -> 21
    check(verify_prefix_consistency(leaves[:7], leaves), "consistency 7 -> 21 verified")
    check(verify_prefix_consistency(leaves[:16], leaves), "consistency 16 -> 21 verified")

    # Negative: mixing 32-byte SHA-256 node into SHA-384 path MUST fail
    peak0, path0 = inclusion_proof(levels21, 21, 0)
    sha256_node = hashlib.sha256(b"downgrade").digest()
    mixed_path = [(path0[0][0], sha256_node)] + path0[1:]
    check(
        not verify_inclusion(leaves[0], peak0, mixed_path),
        "mixed 32-byte SHA-256 node rejected in SHA-384 inclusion",
    )

    # Negative: 32-byte peak rejected in mmr_root
    rejected_peak = False
    try:
        mmr_root([sha256_node])
    except ValueError:
        rejected_peak = True
    check(rejected_peak, "32-byte SHA-256 peak rejected in mmr_root")

    # Negative: tampered leaf data fails inclusion
    check(
        not verify_inclusion(b"tampered", peak0, path0),
        "tampered leaf rejected",
    )

    passed = sum(1 for ok, _ in checks if ok)
    print(json.dumps({"alg": COSE_SHA384, "node_bytes": NODE_LEN, "leaves": 21, "passed": passed, "total": len(checks)}))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
