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
import math
import re
import sys
from decimal import Decimal

_EXP_LEADING_ZERO_RE = re.compile(r"e([+-])0+(\d+)$")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _jcs_float(val: float) -> str:
    """Serialize finite IEEE-754 float per RFC 8785 / ES6 Number.toString."""
    if not math.isfinite(val):
        raise ValueError("RFC 8785 forbids non-finite floats (NaN/Infinity)")
    if math.isclose(val, 0.0, abs_tol=0.0):
        return "0"
    abs_v = abs(val)
    d = Decimal(repr(val)).normalize()
    if abs_v >= 1e-6 and abs_v < 1e21:
        s = format(d, "f")
        if "." in s:
            s = s.rstrip("0").rstrip(".")
        return s
    s = format(d, "e")
    if "." in s:
        mant, exp = s.split("e", 1)
        mant = mant.rstrip("0").rstrip(".")
        s = f"{mant}e{exp}"
    return _EXP_LEADING_ZERO_RE.sub(r"e\1\2", s)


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
        return _jcs_float(val)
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
    try:
        obj = json.loads(raw_json_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
        canon = jcs_canonicalize(obj).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return False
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

    # Fixed RFC 8785 number & duplicate-key checks
    nan_rejected = False
    try:
        jcs_canonicalize(float("nan"))
    except ValueError:
        nan_rejected = True

    checks = [
        (canon_str.startswith('{"a":['), "RFC 8785 ASCII key sort"),
        (canon_str.index("\U00010000") < canon_str.index("\ufffd"), "RFC 8785 UTF-16 code-unit sort"),
        (jcs_canonicalize(-0.0) == "0", "RFC 8785 -0.0 serializes to '0'"),
        (jcs_canonicalize(1.0) == "1", "RFC 8785 1.0 serializes to '1'"),
        (jcs_canonicalize(1e-6) == "0.000001", "RFC 8785 1e-6 fixed-point boundary"),
        (jcs_canonicalize(1e20) == "100000000000000000000", "RFC 8785 1e20 fixed-point boundary"),
        (jcs_canonicalize(1e-7) == "1e-7", "RFC 8785 1e-7 drops leading exponent zero"),
        (jcs_canonicalize(1e21) == "1e+21", "RFC 8785 1e21 scientific boundary"),
        (
            not verify_jcs_evidence(b"1e-6", jcs_sha256_hex(1e-6), require_canonical=True),
            "non-canonical scientific 1e-6 rejected under require_canonical=True",
        ),
        (nan_rejected, "RFC 8785 rejects NaN/Infinity"),
        (
            not verify_jcs_evidence(b'{"a":1,"a":2}', jcs_sha256_hex({"a": 2}), require_canonical=True),
            "duplicate JSON object keys rejected",
        ),
        (verify_jcs_evidence(canon_bytes, expected_dig, require_canonical=True), "canonical JCS evidence accepted"),
        (not verify_jcs_evidence(tampered_bytes, expected_dig, require_canonical=True), "post-sign tampered JCS refused"),
        (not verify_jcs_evidence(noncanon_bytes, expected_dig, require_canonical=True), "non-canonical key/whitespace downgrade refused"),
    ]
    passed = sum(1 for ok, _ in checks if ok)
    print(json.dumps({"profile": "RFC8785_JCS_SHA256", "passed": passed, "total": len(checks), "sha256": expected_dig}))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
