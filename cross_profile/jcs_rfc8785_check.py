#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Standalone stdlib-only RFC 8785 JCS + SHA-256 check (isolated cross-profile).

Implements clean-room RFC 8785 JSON Canonicalization Scheme (UTF-16 code-unit
key ordering and compact encoding) and tests accepted, post-sign-tampered, and
non-canonical key-order downgrade rejection vectors.

Usage: python3 -I cross_profile/jcs_rfc8785_check.py
"""

import hashlib
import json
import sys


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def jcs_canonicalize(val) -> str:
    """Serialize JSON value according to RFC 8785 (string/int/bool/null/list/dict)."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if val == 0.0:
            return "0"
        return repr(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    if isinstance(val, list):
        return "[" + ",".join(jcs_canonicalize(x) for x in val) + "]"
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda kv: _utf16_key(kv[0]))
        parts = [jcs_canonicalize(k) + ":" + jcs_canonicalize(v) for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"unsupported JSON type: {type(val).__name__}")


def jcs_sha256_hex(val) -> str:
    return hashlib.sha256(jcs_canonicalize(val).encode("utf-8")).hexdigest()


def verify_jcs_evidence(raw_json_bytes: bytes, expected_digest_hex: str, require_canonical: bool = True) -> bool:
    obj = json.loads(raw_json_bytes.decode("utf-8"))
    canon = jcs_canonicalize(obj).encode("utf-8")
    if require_canonical and raw_json_bytes != canon:
        return False
    return hashlib.sha256(canon).hexdigest() == expected_digest_hex


def main() -> int:
    # RFC 8785 UTF-16 key sort order check: U+10000 (surrogate pair D800 DC00) > U+FFFD
    sample = {
        "\ufffd": 1,
        "\U00010000": 2,
        "z": "receipt",
        "a": [True, False, None, 42],
    }
    canon_str = jcs_canonicalize(sample)
    canon_bytes = canon_str.encode("utf-8")
    expected_dig = hashlib.sha256(canon_bytes).hexdigest()

    # Non-canonical whitespace / reversed key order
    noncanon_bytes = json.dumps(sample, indent=2, ensure_ascii=False).encode("utf-8")
    tampered_bytes = jcs_canonicalize({**sample, "z": "tampered"}).encode("utf-8")

    checks = [
        (canon_str.startswith('{"a":['), "RFC 8785 ASCII key sort"),
        (canon_str.index("\U00010000") < canon_str.index("\ufffd"), "RFC 8785 UTF-16 code-unit sort"),
        (verify_jcs_evidence(canon_bytes, expected_dig, require_canonical=True), "canonical JCS evidence accepted"),
        (not verify_jcs_evidence(tampered_bytes, expected_dig, require_canonical=True), "post-sign tampered JCS refused"),
        (not verify_jcs_evidence(noncanon_bytes, expected_dig, require_canonical=True), "non-canonical key/whitespace downgrade refused"),
    ]
    passed = sum(1 for ok, _ in checks if ok)
    print(json.dumps({"profile": "RFC8785_JCS_SHA256", "passed": passed, "total": len(checks), "sha256": expected_dig}))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
