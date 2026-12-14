#!/usr/bin/env python3
"""Clean-room independent SCITT Common-Layer & statement-identification verifier.

Pure Python stdlib CBOR (RFC 8949) + cryptography (Ed25519). Zero `cbor2` dependency.
Defaults to `strict=True` (RFC 8949 §4.2.1 Deterministic CBOR), rejecting:
  1. Nesting depth > 16 and container item count > 4096
  2. Duplicate map keys (raw bytes + numeric/bool equivalence) & unhashable keys, plus out-of-order map keys
  3. Trailing bytes after outer envelope or inner protected header
  4. Non-minimal integer / length / tag encodings, non-shortest float encodings, and two-byte simple < 32
  5. Indefinite-length items (unless `--allow-noncanonical` / `strict=False`)
  6. Invalid UTF-8 in text strings
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)

ALG, CONTENT_TYPE, KID, CWT_CLAIMS = 1, 3, 4, 15
HASH_ENVELOPE_ALG, HASH_ENVELOPE_PREIMAGE_CT, HASH_ENVELOPE_LOCATION = 258, 259, 260
ISS, SUB, CTI = 1, 2, 7
EDDSA = -8
SHA256_COSE_ALG = -16
REF = -70001
MAX_ITEMS = 4096
DIGESTS = {-16: ("SHA-256 (COSE algorithm -16)", hashlib.sha256)}
COVERS = ("ToBeSigned", "COSE_Sign1")
COVERED_BYTES = {
    "ToBeSigned": (
        'the Sig_structure ["Signature1", body_protected, external_aad, payload] of the referenced '
        "COSE_Sign1, encoded as RFC 9052 sections 4.4 and 9 specify; the protected value is the original "
        "byte-string contents; external_aad is the empty byte string and the payload is embedded"
    ),
    "COSE_Sign1": "the bytes of the whole referenced COSE_Sign1, tag and signature included",
}
FIELDS = {
    "top": ({"statements", "references"}, {"package", "reference_format"}),
    "statement": (
        {"public_key", "iss", "sub", "sha256_to_be_signed", "sha256_cose_sign1", "size_bytes"},
        set(),
    ),
    "reference": (
        {"from", "location", "to", "digest_algorithm", "covers", "covered_bytes", "digest"},
        {"why_these_bytes"},
    ),
}
LOCATION = re.compile(rf"\Aprotected header, label {REF}, entry (0|[1-9][0-9]*)\Z")


class Malformed(ValueError):
    """Raised on any malformed CBOR, COSE, or JSON manifest input."""


@dataclass(frozen=True)
class CborTag:
    tag: int
    value: Any


@dataclass(frozen=True)
class CborSimple:
    value: int


@dataclass(frozen=True)
class CborItem:
    value: Any
    start: int
    end: int
    children: tuple[CborItem, ...] = ()
    tag_inner: CborItem | None = None


def _get_int_key(mapping: dict[Any, Any], key: int) -> tuple[bool, Any]:
    """Lookup strictly by integer key type (preventing bool True == 1 or float 1.0 == 1 aliasing)."""
    for k, v in mapping.items():
        if type(k) is int and k == key:
            return True, v
    return False, None


def _get_str_key(mapping: dict[Any, Any], key: str) -> tuple[bool, Any]:
    """Lookup strictly by text-string key type."""
    for k, v in mapping.items():
        if type(k) is str and k == key:
            return True, v
    return False, None


def _read_uint(data: bytes, pos: int, info: int, major: int, strict: bool) -> tuple[int | None, int]:
    if info < 24:
        return info, pos
    if info < 28:
        width = 1 << (info - 24)
        if pos + width > len(data):
            raise Malformed("truncated integer argument")
        val = int.from_bytes(data[pos : pos + width], "big")
        if strict and major != 7:
            min_allowed = {1: 24, 2: 256, 4: 65536, 8: 1 << 32}[width]
            if val < min_allowed:
                raise Malformed(f"non-minimal integer encoding width={width} val={val} at byte {pos - 1}")
        return val, pos + width
    if info == 31:
        if strict:
            raise Malformed(f"indefinite-length item rejected in strict mode at byte {pos - 1}")
        return None, pos
    raise Malformed(f"reserved additional info {info} at byte {pos - 1}")


def _decode_float16(raw2: bytes) -> float:
    return float(struct.unpack(">e", raw2)[0])


def _fits_f16_exact(val: float) -> bool:
    try:
        packed = struct.pack(">e", val)
    except OverflowError:
        return False
    unpacked = float(struct.unpack(">e", packed)[0])
    return math.isclose(unpacked, val, rel_tol=0.0, abs_tol=0.0) and (math.copysign(1.0, unpacked) < 0) == (
        math.copysign(1.0, val) < 0
    )


def _fits_f32_exact(val: float) -> bool:
    try:
        packed = struct.pack(">f", val)
    except OverflowError:
        return False
    unpacked = float(struct.unpack(">f", packed)[0])
    return math.isclose(unpacked, val, rel_tol=0.0, abs_tol=0.0) and (math.copysign(1.0, unpacked) < 0) == (
        math.copysign(1.0, val) < 0
    )


def _key_repr(val: Any) -> Any:
    """Hashable representation for exact + numeric-equivalent map key duplicate detection."""
    if isinstance(val, bool):
        return ("num", 1 if val else 0)
    if isinstance(val, int):
        return ("num", val)
    if isinstance(val, float):
        if math.isnan(val):
            return ("nan", struct.pack(">d", val))
        if math.isclose(val, 0.0, rel_tol=0.0, abs_tol=0.0):
            return ("num", 0)
        if val.is_integer():
            return ("num", int(val))
        return ("float", val)
    if isinstance(val, bytes):
        return ("bytes", val)
    if isinstance(val, str):
        return ("str", val)
    if isinstance(val, tuple):
        return ("tuple", tuple(_key_repr(x) for x in val))
    if isinstance(val, list):
        return ("list", tuple(_key_repr(x) for x in val))
    if isinstance(val, dict):
        return ("dict", tuple(sorted((_key_repr(k), _key_repr(v)) for k, v in val.items())))
    if isinstance(val, CborTag):
        return ("tag", val.tag, _key_repr(val.value))
    if isinstance(val, CborSimple):
        return ("simple", val.value)
    if val is None:
        return ("none",)
    return ("other", repr(val))


def parse_cbor_item(data: bytes, pos: int = 0, depth: int = 0, strict: bool = True) -> CborItem:
    if depth > 16 or pos >= len(data):
        raise Malformed("truncated or nested too deeply")
    start = pos
    head = data[pos]
    major, info = head >> 5, head & 31
    pos += 1

    if info == 31 and major not in (2, 3, 4, 5):
        raise Malformed(f"indefinite length not allowed for major type {major} at byte {start}")

    arg, pos = _read_uint(data, pos, info, major, strict)

    if major == 0:
        if arg is None:
            raise Malformed("unexpected indefinite uint")
        return CborItem(arg, start, pos)
    if major == 1:
        if arg is None:
            raise Malformed("unexpected indefinite nint")
        return CborItem(-1 - arg, start, pos)
    if major in (2, 3):
        if arg is None:
            chunks: list[bytes] = []
            while True:
                if len(chunks) >= MAX_ITEMS:
                    raise Malformed("indefinite string exceeds item limit")
                if pos >= len(data):
                    raise Malformed("unterminated indefinite byte/text string")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                c_major = data[pos] >> 5
                c_info = data[pos] & 31
                if c_major != major or c_info == 31:
                    raise Malformed(f"invalid chunk inside indefinite string at byte {pos}")
                chunk = parse_cbor_item(data, pos, depth + 1, strict=strict)
                if major == 2:
                    if not isinstance(chunk.value, bytes):
                        raise Malformed("invalid bstr chunk")
                    chunks.append(chunk.value)
                else:
                    if not isinstance(chunk.value, str):
                        raise Malformed("invalid tstr chunk")
                    chunks.append(chunk.value.encode("utf-8"))
                pos = chunk.end
            joined = b"".join(chunks)
            if major == 3:
                try:
                    return CborItem(joined.decode("utf-8", errors="strict"), start, pos)
                except UnicodeDecodeError as exc:
                    raise Malformed(f"invalid UTF-8 in text string: {exc}") from exc
            return CborItem(joined, start, pos)
        if pos + arg > len(data):
            raise Malformed("truncated byte/text string")
        raw_bytes = data[pos : pos + arg]
        pos += arg
        if major == 3:
            try:
                return CborItem(raw_bytes.decode("utf-8", errors="strict"), start, pos)
            except UnicodeDecodeError as exc:
                raise Malformed(f"invalid UTF-8 in text string: {exc}") from exc
        return CborItem(raw_bytes, start, pos)
    if major == 4:
        items: list[CborItem] = []
        if arg is None:
            while True:
                if len(items) >= MAX_ITEMS:
                    raise Malformed("array exceeds item limit")
                if pos >= len(data):
                    raise Malformed("unterminated indefinite array")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                child = parse_cbor_item(data, pos, depth + 1, strict=strict)
                items.append(child)
                pos = child.end
        else:
            if arg > MAX_ITEMS:
                raise Malformed("array exceeds item limit")
            for _ in range(arg):
                child = parse_cbor_item(data, pos, depth + 1, strict=strict)
                items.append(child)
                pos = child.end
        return CborItem([c.value for c in items], start, pos, children=tuple(items))
    if major == 5:
        out_map: dict[Any, Any] = {}
        seen_exact: set[bytes] = set()
        seen_equiv: set[Any] = set()
        children: list[CborItem] = []
        prev_k_raw: bytes | None = None
        count = 0
        if arg is not None and arg > MAX_ITEMS:
            raise Malformed("map exceeds item limit")
        while (data[pos : pos + 1] != b"\xff") if arg is None else (count < arg):
            if count >= MAX_ITEMS:
                raise Malformed("map exceeds item limit")
            if pos >= len(data):
                raise Malformed("unterminated map")
            k_item = parse_cbor_item(data, pos, depth + 1, strict=strict)
            k_raw = data[k_item.start : k_item.end]
            k_eq = _key_repr(k_item.value)
            if k_raw in seen_exact or k_eq in seen_equiv:
                raise Malformed(f"duplicate map key {k_item.value!r}")
            if strict and prev_k_raw is not None and not (prev_k_raw < k_raw):
                raise Malformed("out-of-order map key in strict mode (RFC 8949 §4.2.1)")
            prev_k_raw = k_raw
            seen_exact.add(k_raw)
            seen_equiv.add(k_eq)
            v_item = parse_cbor_item(data, k_item.end, depth + 1, strict=strict)
            try:
                out_map[k_item.value] = v_item.value
            except TypeError as exc:
                raise Malformed(f"unhashable map key {k_item.value!r}") from exc
            children.append(k_item)
            children.append(v_item)
            pos = v_item.end
            count += 1
        if arg is None:
            if pos >= len(data) or data[pos] != 0xFF:
                raise Malformed("unterminated indefinite map")
            pos += 1
        return CborItem(out_map, start, pos, children=tuple(children))
    if major == 6:
        if arg is None:
            raise Malformed("indefinite tag not allowed")
        inner = parse_cbor_item(data, pos, depth + 1, strict=strict)
        return CborItem(CborTag(arg, inner.value), start, inner.end, tag_inner=inner)
    # major == 7
    if info < 20:
        return CborItem(CborSimple(info), start, pos)
    if info == 20:
        return CborItem(False, start, pos)
    if info == 21:
        return CborItem(True, start, pos)
    if info == 22:
        return CborItem(None, start, pos)
    if info == 23:
        return CborItem(CborSimple(23), start, pos)
    if info == 24:
        if arg is None:
            raise Malformed("missing simple value")
        if arg < 32:
            raise Malformed(f"simple value {arg} below 32 in two-byte form at byte {start}")
        return CborItem(CborSimple(arg), start, pos)
    if info == 25:
        raw2 = data[start + 1 : pos]
        val16 = _decode_float16(raw2)
        if strict and math.isnan(val16) and raw2 != b"\x7e\x00":
            raise Malformed("non-canonical NaN in strict mode (RFC 8949 §4.2.1)")
        return CborItem(val16, start, pos)
    if info == 26:
        val32 = float(struct.unpack(">f", data[start + 1 : pos])[0])
        if strict and (math.isnan(val32) or _fits_f16_exact(val32)):
            raise Malformed("non-shortest binary32 float in strict mode (RFC 8949 §4.2.1)")
        return CborItem(val32, start, pos)
    if info == 27:
        val64 = float(struct.unpack(">d", data[start + 1 : pos])[0])
        if strict and (math.isnan(val64) or _fits_f32_exact(val64)):
            raise Malformed("non-shortest binary64 float in strict mode (RFC 8949 §4.2.1)")
        return CborItem(val64, start, pos)
    raise Malformed(f"invalid major 7 info {info} at byte {start}")


def parse_cbor_exact(data: bytes, strict: bool = True) -> CborItem:
    item = parse_cbor_item(data, 0, 0, strict=strict)
    if item.end != len(data):
        raise Malformed(f"{len(data) - item.end} trailing byte(s) after CBOR item")
    return item


def encode_cbor_uint_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < (1 << 32):
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def encode_bstr(data: bytes) -> bytes:
    return encode_cbor_uint_head(2, len(data)) + data


def encode_tstr(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_cbor_uint_head(3, len(raw)) + raw


def to_be_signed(protected: bytes, payload: bytes, external_aad: bytes = b"") -> bytes:
    """RFC 9052 §4.4 & §9 Sig_structure = ["Signature1", body_protected, external_aad, payload].
    Requires explicit payload bytes; detached (nil) statements must supply detached content explicitly.
    """
    return b"\x84" + encode_tstr("Signature1") + encode_bstr(protected) + encode_bstr(external_aad) + encode_bstr(payload)


@dataclass(frozen=True)
class ParsedSign1:
    tagged: bool
    protected: bytes
    unprotected: dict[Any, Any]
    payload: bytes | None
    signature: bytes
    protected_map: dict[Any, Any]
    unprotected_span: tuple[int, int]
    raw_bytes: bytes

    def raw_splice_0xa0(self) -> bytes:
        if not self.tagged:
            raise Malformed("raw_splice_0xa0 requires CBOR tag 18")
        u_start, u_end = self.unprotected_span
        return self.raw_bytes[:u_start] + b"\xa0" + self.raw_bytes[u_end:]

    def canonical_reencode_0xa0(self) -> bytes:
        if not self.tagged:
            raise Malformed("canonical_reencode_0xa0 requires CBOR tag 18")
        pl_enc = b"\xf6" if self.payload is None else encode_bstr(self.payload)
        return b"\xd2\x84" + encode_bstr(self.protected) + b"\xa0" + pl_enc + encode_bstr(self.signature)


def open_sign1(raw: bytes, strict: bool = True) -> ParsedSign1:
    root = parse_cbor_exact(raw, strict=strict)
    tagged = isinstance(root.value, CborTag)
    if tagged:
        if root.tag_inner is None:
            raise Malformed("missing CBOR tag inner item")
        if root.value.tag != 18:
            raise Malformed(f"tag {root.value.tag}, not 18 (COSE_Sign1)")
        arr_item = root.tag_inner
    else:
        arr_item = root

    if not isinstance(arr_item.value, list) or len(arr_item.children) != 4:
        raise Malformed("a COSE_Sign1 is an array of four elements")

    p_item, u_item, pl_item, s_item = arr_item.children
    if not isinstance(p_item.value, bytes):
        raise Malformed("the protected header is not a byte string")
    if not isinstance(u_item.value, dict):
        raise Malformed("the unprotected header is not a map")
    if not (isinstance(pl_item.value, bytes) or pl_item.value is None):
        raise Malformed("the payload is not a byte string or nil")
    if not isinstance(s_item.value, bytes):
        raise Malformed("the signature is not a byte string")

    if len(p_item.value) == 0:
        protected_map: dict[Any, Any] = {}
    else:
        p_root = parse_cbor_exact(p_item.value, strict=strict)
        if not isinstance(p_root.value, dict):
            raise Malformed("the protected header is not a map")
        protected_map = p_root.value

    return ParsedSign1(
        tagged=tagged,
        protected=p_item.value,
        unprotected=u_item.value,
        payload=pl_item.value,
        signature=s_item.value,
        protected_map=protected_map,
        unprotected_span=(u_item.start, u_item.end),
        raw_bytes=raw,
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signature_ok(key: Ed25519PublicKey, signature: bytes, message: bytes) -> bool:
    try:
        key.verify(signature, message)
        return True
    except InvalidSignature:
        return False


def no_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise Malformed(f"duplicate member name(s) {repeated} in one object")
    return dict(pairs)


def _validate_cli_path(raw_path: str | Path) -> Path:
    raw_str = os.fspath(raw_path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Invalid CLI path")
    resolved = Path(raw_str).resolve(strict=False)
    root_dir = Path(os.path.abspath(os.sep)).resolve(strict=False)
    if not resolved.is_relative_to(root_dir):
        raise ValueError(f"Path outside filesystem root: {resolved}")
    return resolved


def _safe_child_path(base_dir: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError("Invalid relative path")
    safe_base = _validate_cli_path(base_dir)
    candidate = (safe_base / rel_path).resolve(strict=False)
    if not candidate.is_relative_to(safe_base):
        raise ValueError(f"Path escapes base directory: {rel_path}")
    return candidate


def read_hex(path: Path) -> bytes:
    safe_path = _validate_cli_path(path)
    return bytes.fromhex("".join(safe_path.read_text(encoding="ascii").split()))


def cmd_verify(pkg_dir: Path, as_json: bool = False, strict: bool = True) -> int:
    failed = 0
    lines: list[str] = []

    def check(ok: bool, text: str) -> None:
        nonlocal failed
        lines.append(("OK   " if ok else "FAIL ") + text)
        failed += not ok

    try:
        safe_pkg_dir = _validate_cli_path(pkg_dir)
        doc = json.loads(
            _safe_child_path(safe_pkg_dir, "references.json").read_text(encoding="utf-8"),
            object_pairs_hook=no_duplicate_members,
        )
    except (OSError, ValueError, Malformed) as exc:
        msg = f"references.json: {type(exc).__name__}: {exc}"
        if as_json:
            print(json.dumps({"ok": False, "failed": 1, "checks": 1, "strict": strict, "error": msg}, indent=2))
        else:
            print(f"FAIL {msg}")
            print("FAILED: 1 check(s) failed (1 checks)")
        return 1

    for level, parts in (
        [("top", [doc])]
        + [("statement", list(doc["statements"].values()))]
        + [("reference", list(doc["references"]))]
    ):
        checked, described = FIELDS[level]
        for i, part in enumerate(parts):
            unknown = sorted(set(part) - checked - described)
            missing = sorted(checked - set(part))
            check(
                not unknown and not missing,
                f"manifest {level} {i}: every field is checked or a named description"
                + (f" (unknown: {unknown})" if unknown else "")
                + (f" (missing: {missing})" if missing else ""),
            )

    files = sorted(p.name for p in safe_pkg_dir.glob("*.cose.hex"))
    listed = sorted(doc["statements"])
    check(files == listed, f"statement files {files} are the {len(listed)} references.json lists")

    parsed: dict[str, ParsedSign1] = {}
    tbs: dict[str, bytes] = {}
    keys: dict[str, Ed25519PublicKey] = {}

    for name, want in doc["statements"].items():
        try:
            raw = read_hex(_safe_child_path(safe_pkg_dir, name))
            sign1 = open_sign1(raw, strict=strict)
            loaded_key = load_pem_public_key(_safe_child_path(safe_pkg_dir, want["public_key"]).read_bytes())
        except (OSError, ValueError, Malformed) as exc:
            check(False, f"{name}: error loading statement/key ({type(exc).__name__}: {exc})")
            continue
        if not isinstance(loaded_key, Ed25519PublicKey):
            check(False, f"{name}: public key is not Ed25519")
            continue
        if sign1.payload is None:
            check(False, f"{name}: detached payload (nil) without detached bytes")
            continue
        parsed[name] = sign1
        tbs[name] = to_be_signed(sign1.protected, sign1.payload)
        keys[name] = loaded_key
        has_alg, alg_val = _get_int_key(sign1.protected_map, ALG)
        alg_is_eddsa = has_alg and type(alg_val) is int and alg_val == EDDSA
        check(
            sign1.tagged and alg_is_eddsa,
            f"{name}: clean-room CBOR COSE_Sign1, tag 18, integer alg -8 (EdDSA)",
        )
        check(want.get("size_bytes") == len(raw), f"{name}: size_bytes {want.get('size_bytes')} == {len(raw)}")
        check(signature_ok(loaded_key, sign1.signature, tbs[name]), f"{name}: Ed25519 signature verifies")
        check(sha256_hex(tbs[name]) == want["sha256_to_be_signed"], f"{name}: ToBeSigned SHA-256 matches")
        check(sha256_hex(raw) == want["sha256_cose_sign1"], f"{name}: whole COSE_Sign1 SHA-256 matches")
        has_claims, claims_val = _get_int_key(sign1.protected_map, CWT_CLAIMS)
        claims = claims_val if (has_claims and isinstance(claims_val, dict)) else {}
        has_iss, iss_val = _get_int_key(claims, ISS)
        has_sub, sub_val = _get_int_key(claims, SUB)
        check(
            has_iss and has_sub and iss_val == want["iss"] and sub_val == want["sub"],
            f"{name}: iss {iss_val}, sub {sub_val}",
        )
        check(
            sign1.raw_splice_0xa0() == raw and sign1.canonical_reencode_0xa0() == raw,
            f"{name}: raw_splice_0xa0 == canonical_reencode_0xa0 == registered bytes ({len(raw)} bytes)",
        )

    carried: dict[tuple[str, int], Any] = {}
    for name, sign1 in parsed.items():
        has_ref, entries = _get_int_key(sign1.protected_map, REF)
        if not has_ref:
            continue
        if not isinstance(entries, list):
            check(False, f"{name}: REF label {REF} is not an array")
            continue
        for i, entry in enumerate(entries):
            carried[(name, i)] = entry

    by_slot: dict[tuple[str, int], tuple[int, dict[str, Any]]] = {}
    for n, ref in enumerate(doc["references"]):
        form = LOCATION.match(ref["location"]) if isinstance(ref.get("location"), str) else None
        check(form is not None, f"reference {n}: valid location format")
        if form is not None:
            slot = (ref["from"], int(form.group(1)))
            if slot in by_slot:
                check(False, f"reference {n}: duplicate slot {slot}")
                continue
            by_slot[slot] = (n, ref)

    for name, i in sorted(set(carried) - set(by_slot)):
        check(False, f"{name} carries unlisted reference entry {i}")
    for (name, i), (n, _ref) in sorted(by_slot.items()):
        if (name, i) not in carried:
            check(False, f"reference {n}: {name} missing entry {i}")

    for (src, i), (n, ref) in sorted(by_slot.items(), key=lambda kv: kv[1][0]):
        if (src, i) not in carried:
            continue
        entry = carried[(src, i)]
        dst = ref["to"]
        if not (
            isinstance(entry, list)
            and len(entry) == 3
            and type(entry[0]) is int
            and entry[0] in DIGESTS
            and isinstance(entry[1], str)
            and entry[1] in COVERS
            and isinstance(entry[2], bytes)
        ):
            check(False, f"reference {n}: invalid carried entry structure {entry!r}")
            continue
        name_of, digest_of = DIGESTS[entry[0]]
        check(
            entry == [entry[0], ref["covers"], bytes.fromhex(ref["digest"])],
            f"reference {n}: signed entry matches manifest",
        )
        check(ref.get("digest_algorithm") == name_of, f"reference {n}: digest_algorithm matches")
        check(ref.get("covered_bytes") == COVERED_BYTES[entry[1]], f"reference {n}: covered_bytes matches")
        if dst not in parsed:
            check(False, f"reference {n}: missing target {dst}")
            continue
        covered = tbs[dst] if entry[1] == "ToBeSigned" else parsed[dst].raw_bytes
        check(digest_of(covered).digest() == entry[2], f"reference {n}: {src} -> {dst} digest matches")

    a, b = "01-original.cose.hex", "03-correction.cose.hex"
    if a in parsed and b in parsed:
        _, ca = _get_int_key(parsed[a].protected_map, CWT_CLAIMS)
        _, cb = _get_int_key(parsed[b].protected_map, CWT_CLAIMS)
        _, iss_a = _get_int_key(ca, ISS)
        _, sub_a = _get_int_key(ca, SUB)
        _, iss_b = _get_int_key(cb, ISS)
        _, sub_b = _get_int_key(cb, SUB)
        check(
            iss_a == iss_b and sub_a == sub_b and sha256_hex(tbs[a]) != sha256_hex(tbs[b]),
            f"{a} and {b}: same iss/sub, distinct ToBeSigned",
        )
        sa = parsed[a]
        base_0xa0 = sha256_hex(sa.raw_splice_0xa0())
        pl_a = sa.payload if sa.payload is not None else b""
        mut_private = (
            b"\xd2\x84"
            + encode_bstr(sa.protected)
            + b"\xa1\x3a\x00\x01\x11\x71\x62ok"
            + encode_bstr(pl_a)
            + encode_bstr(sa.signature)
        )
        mut_receipt_x5 = (
            b"\xd2\x84"
            + encode_bstr(sa.protected)
            + b"\xa2\x18\x21\x42\xaa\xbb\x19\x01\x8a\x81\x43\x01\x02\x03"
            + encode_bstr(pl_a)
            + encode_bstr(sa.signature)
        )
        for label, mutated in (("private -70002", mut_private), ("x5chain(33)+receipt(394)", mut_receipt_x5)):
            m_parsed = open_sign1(mutated, strict=strict)
            m_pl = m_parsed.payload if m_parsed.payload is not None else b""
            check(
                signature_ok(keys[a], m_parsed.signature, to_be_signed(m_parsed.protected, m_pl))
                and sha256_hex(mutated) != sha256_hex(sa.raw_bytes)
                and sha256_hex(m_parsed.raw_splice_0xa0()) == base_0xa0
                and sha256_hex(m_parsed.canonical_reencode_0xa0()) == base_0xa0,
                f"{a} with {label}: whole digest changed, 0xa0 digest invariant ({base_0xa0[:16]}...)",
            )
    else:
        check(False, "01-original and 03-correction not both parsed")

    if as_json:
        print(
            json.dumps(
                {
                    "ok": failed == 0,
                    "failed": failed,
                    "checks": len(lines),
                    "strict": strict,
                    "statements": {
                        k: {
                            "sha256_whole": sha256_hex(v.raw_bytes),
                            "sha256_tbs": sha256_hex(tbs[k]),
                            "sha256_raw_splice_0xa0": sha256_hex(v.raw_splice_0xa0()),
                            "sha256_canonical_0xa0": sha256_hex(v.canonical_reencode_0xa0()),
                        }
                        for k, v in parsed.items()
                    },
                },
                indent=2,
            )
        )
    else:
        for line in lines:
            print(line)
        print(f"{'FAILED' if failed else 'ALL OK'}: {failed} check(s) failed ({len(lines)} checks)")
    return 1 if failed else 0


def cmd_verify_triad(triad_path: Path, as_json: bool = False, strict: bool = True) -> int:
    failed = 0
    lines: list[str] = []

    def check(ok: bool, text: str) -> None:
        nonlocal failed
        lines.append(("OK   " if ok else "FAIL ") + text)
        failed += not ok

    triad_sha256 = ""
    doc: Any = None
    try:
        safe_triad_path = _validate_cli_path(triad_path)
        raw_json = safe_triad_path.read_bytes()
    except (OSError, ValueError) as exc:
        check(False, f"triad file unreadable: {exc}")
        raw_json = None

    if raw_json is not None:
        triad_sha256 = hashlib.sha256(raw_json).hexdigest()
        try:
            doc = json.loads(raw_json.decode("utf-8"), object_pairs_hook=no_duplicate_members)
        except (UnicodeDecodeError, json.JSONDecodeError, Malformed) as exc:
            check(False, f"triad JSON invalid: {exc}")
            doc = None
        else:
            if not isinstance(doc, dict):
                check(False, "triad JSON root must be an object")
                doc = None

    statements_out: dict[str, dict[str, str]] = {}
    if isinstance(doc, dict):
        key_info = doc.get("test_only_key")
        if not isinstance(key_info, dict):
            check(False, "test_only_key must be a JSON object")
            key_info = {}
        seed_label = key_info.get("seed_label_ascii")
        seed_hex = key_info.get("seed_hex")
        pub_raw_hex = key_info.get("public_key_raw_hex")
        pub_pem = key_info.get("public_key_pem")
        key_fields_ok = all(isinstance(v, str) for v in (seed_label, seed_hex, pub_raw_hex, pub_pem))
        check(key_fields_ok, "test_only_key fields are strings")

        vk: Ed25519PublicKey | None = None
        if (
            isinstance(seed_label, str)
            and isinstance(seed_hex, str)
            and isinstance(pub_raw_hex, str)
            and isinstance(pub_pem, str)
        ):
            try:
                expected_seed_hex = hashlib.sha256(seed_label.encode("ascii")).hexdigest()
                check(seed_hex == expected_seed_hex, "seed_hex matches SHA-256 of seed_label_ascii")
                sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
                derived_pub = sk.public_key()
                derived_raw = derived_pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                check(derived_raw == pub_raw_hex, "public_key_raw_hex derived from seed")
                loaded_pem = load_pem_public_key(pub_pem.encode("ascii"))
                if isinstance(loaded_pem, Ed25519PublicKey):
                    pem_raw = loaded_pem.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                    check(pem_raw == pub_raw_hex, "public_key_pem matches public_key_raw_hex")
                    vk = loaded_pem
                else:
                    check(False, "public_key_pem is not Ed25519")
            except Exception as exc:  # noqa: BLE001
                check(False, f"test_only_key parse/derivation failed: {exc}")

        shared_cti_hex = doc.get("shared_cti_hex")
        s3_cti_hex = doc.get("s3_cti_hex")
        receipt_ascii = doc.get("receipt_placeholder_ascii")
        top_str_ok = all(isinstance(v, str) and bool(v) for v in (shared_cti_hex, s3_cti_hex, receipt_ascii))
        check(top_str_ok, "shared_cti_hex, s3_cti_hex, and receipt_placeholder_ascii are non-empty strings")
        if isinstance(shared_cti_hex, str) and isinstance(s3_cti_hex, str):
            check(s3_cti_hex != shared_cti_hex, "s3 cti differs from shared cti")
        stmts_hex = doc.get("statements_hex")
        expected_order = ["s1", "s2", "s3", "s1_transparent"]
        stmts_ok = isinstance(stmts_hex, dict) and set(stmts_hex.keys()) == set(expected_order)
        check(stmts_ok, "statements_hex has s1, s2, s3, s1_transparent")
        if not isinstance(stmts_hex, dict):
            stmts_hex = {}

        parsed: dict[str, ParsedSign1] = {}
        payload_maps: dict[str, dict[Any, Any]] = {}
        ctis: dict[str, bytes] = {}
        iss_vals: set[str] = set()
        sub_vals: set[str] = set()
        iss_count = 0
        sub_count = 0

        for name in expected_order:
            hx = stmts_hex.get(name)
            if not isinstance(hx, str):
                check(False, f"{name} hex entry must be a string")
                continue
            try:
                raw = bytes.fromhex(hx)
                s = open_sign1(raw, strict=strict)
                check(s.tagged, f"{name} is CBOR tag 18")
                check(s.payload is not None, f"{name} has embedded payload")
                pl_item = parse_cbor_exact(s.payload, strict=strict) if s.payload is not None else None
                check(pl_item is not None and isinstance(pl_item.value, dict), f"{name} payload is strict CBOR map")
                # Also parse unprotected header bytes strictly
                u_start, u_end = s.unprotected_span
                u_item = parse_cbor_exact(s.raw_bytes[u_start:u_end], strict=strict)
                check(isinstance(u_item.value, dict), f"{name} unprotected header is strict CBOR map")

                has_alg, alg = _get_int_key(s.protected_map, ALG)
                has_ct, ct = _get_int_key(s.protected_map, CONTENT_TYPE)
                has_cwt, cwt = _get_int_key(s.protected_map, CWT_CLAIMS)
                check(has_alg and type(alg) is int and alg == EDDSA, f"{name} protected alg == -8 (EdDSA)")
                check(has_ct and ct == "application/scitt-tmif-provenance+cbor", f"{name} content_type matches TMIF provenance")
                check(has_cwt and isinstance(cwt, dict), f"{name} CWT_CLAIMS (15) is a map")
                if has_cwt and isinstance(cwt, dict):
                    has_iss, iss = _get_int_key(cwt, ISS)
                    has_sub, sub = _get_int_key(cwt, SUB)
                    has_cti, cti = _get_int_key(cwt, 7)
                    if has_iss and isinstance(iss, str):
                        iss_vals.add(iss)
                        iss_count += 1
                    if has_sub and isinstance(sub, str):
                        sub_vals.add(sub)
                        sub_count += 1
                    if has_cti and isinstance(cti, bytes):
                        ctis[name] = cti
                        exp_cti = s3_cti_hex if name == "s3" else shared_cti_hex
                        check(isinstance(exp_cti, str) and cti.hex() == exp_cti, f"{name} cti matches expected hex")
                    else:
                        check(False, f"{name} missing byte-string cti (7)")

                if s.tagged and s.payload is not None:
                    tbs = to_be_signed(s.protected, s.payload)
                    if vk is not None:
                        check(signature_ok(vk, s.signature, tbs), f"{name} Ed25519 signature valid")
                    else:
                        check(False, f"{name} Ed25519 signature skipped (invalid key)")
                    splice_b = s.raw_splice_0xa0()
                    canon_b = s.canonical_reencode_0xa0()
                    check(splice_b == canon_b, f"{name} raw_splice_0xa0 == canonical_reencode_0xa0")
                    statements_out[name] = {
                        "sha256_whole": sha256_hex(raw),
                        "sha256_tbs": sha256_hex(tbs),
                        "sha256_raw_splice_0xa0": sha256_hex(splice_b),
                        "sha256_canonical_0xa0": sha256_hex(canon_b),
                    }
                parsed[name] = s
                if pl_item is not None and isinstance(pl_item.value, dict):
                    payload_maps[name] = pl_item.value
            except (ValueError, Malformed) as exc:
                check(False, f"{name} strict parse/verify failed: {exc}")

        check(iss_count == 4 and len(iss_vals) == 1, "all 4 statements share identical iss")
        check(sub_count == 4 and len(sub_vals) == 1, "all 4 statements share identical sub")
        if "s1" in ctis and "s2" in ctis and "s3" in ctis:
            check(
                ctis["s1"] == ctis["s2"] and ctis["s3"] != ctis["s1"],
                "s1 and s2 share verified cti while s3 cti is distinct",
            )

        if set(parsed.keys()) == set(expected_order) and set(statements_out.keys()) == set(expected_order):
            s1, s2, s3, s1t = parsed["s1"], parsed["s2"], parsed["s3"], parsed["s1_transparent"]
            check(s1.protected == s2.protected, "s1 and s2 share identical protected bytes")
            check(s1.payload != s2.payload, "s1 and s2 payloads differ")
            check(s1.unprotected == {} and s2.unprotected == {} and s3.unprotected == {}, "s1, s2, s3 unprotected headers are empty")
            check(
                s1t.protected == s1.protected and s1t.payload == s1.payload and s1t.signature == s1.signature,
                "s1_transparent preserves s1 protected, payload, and signature",
            )
            has_rcpt, rcpt_val = _get_int_key(s1t.unprotected, 394)
            rcpt_bytes = receipt_ascii.encode("ascii") if isinstance(receipt_ascii, str) and receipt_ascii.isascii() else None
            check(
                rcpt_bytes is not None and len(s1t.unprotected) == 1 and has_rcpt and rcpt_val == [rcpt_bytes],
                "s1_transparent unprotected header holds placeholder receipt under label 394 only",
            )
            check(
                statements_out["s1"]["sha256_whole"] != statements_out["s1_transparent"]["sha256_whole"],
                "envelope digest changes after receipt attachment",
            )
            check(
                statements_out["s1"]["sha256_raw_splice_0xa0"] == statements_out["s1_transparent"]["sha256_raw_splice_0xa0"],
                "as-registered 0xa0 splice digest survives receipt attachment",
            )
            check(
                statements_out["s1"]["sha256_tbs"] == statements_out["s1_transparent"]["sha256_tbs"],
                "ToBeSigned digest survives receipt attachment",
            )

            s3_pl = payload_maps.get("s3")
            s3_refs = doc.get("s3_references")
            if not isinstance(s3_refs, dict):
                check(False, "s3_references must be a JSON object")
                s3_refs = {}
            if not isinstance(s3_pl, dict):
                check(False, "s3 payload map unavailable for reference checks")
            else:
                has_sup, sup_cti = _get_int_key(s3_pl, 12)
                x_tbs = s3_pl.get("x-supersedes-tbs")
                x_reg = s3_pl.get("x-supersedes-as-registered")
                check(
                    has_sup
                    and isinstance(sup_cti, bytes)
                    and sup_cti.hex() == s3_refs.get("supersedes_cti_hex")
                    and ctis.get("s1") == sup_cti
                    and ctis.get("s2") == sup_cti,
                    "s3 supersedes-cti (12) matches s3_references and verified s1/s2 shared cti",
                )

                def _extract_digest_ref(obj: Any) -> str:
                    if not isinstance(obj, dict):
                        return ""
                    has_a, a_val = _get_int_key(obj, 1)
                    has_d, d_val = _get_int_key(obj, 2)
                    if has_a and type(a_val) is int and a_val == -16 and has_d and isinstance(d_val, bytes):
                        return d_val.hex()
                    return ""

                x_tbs_hex = _extract_digest_ref(x_tbs)
                x_reg_hex = _extract_digest_ref(x_reg)
                check(
                    bool(x_tbs_hex)
                    and x_tbs_hex == s3_refs.get("x_supersedes_tbs_sha256_hex")
                    and x_tbs_hex == statements_out["s1"]["sha256_tbs"],
                    "s3 x-supersedes-tbs matches s1 ToBeSigned SHA-256",
                )
                check(
                    bool(x_reg_hex)
                    and x_reg_hex == s3_refs.get("x_supersedes_as_registered_sha256_hex")
                    and x_reg_hex == statements_out["s1"]["sha256_raw_splice_0xa0"],
                    "s3 x-supersedes-as-registered matches s1 as-registered SHA-256",
                )

                expected_pools = {
                    "A_registered": ["s1", "s2", "s3"],
                    "B_after_receipt": ["s1_transparent", "s2", "s3"],
                }
                pools = doc.get("pools")
                exp_sel = doc.get("expected_selection")
                check(
                    isinstance(pools, dict) and pools == expected_pools,
                    "pools defines exact documented A_registered and B_after_receipt memberships",
                )
                if not isinstance(exp_sel, dict):
                    check(False, "expected_selection must be a JSON object")
                    exp_sel = {}
                for pool_name, members in expected_pools.items():
                    sel_cti = [m for m in members if has_sup and ctis.get(m) == sup_cti]
                    sel_tbs = [m for m in members if statements_out.get(m, {}).get("sha256_tbs") == x_tbs_hex]
                    sel_reg = [m for m in members if statements_out.get(m, {}).get("sha256_raw_splice_0xa0") == x_reg_hex]
                    sel_env = [m for m in members if statements_out.get(m, {}).get("sha256_whole") == x_reg_hex]
                    raw_cti = exp_sel.get("cti")
                    raw_tbs = exp_sel.get("tbs")
                    raw_reg = exp_sel.get("as_registered")
                    raw_env = exp_sel.get("envelope_bytes_held")
                    exp_cti_map: dict[str, Any] = raw_cti if isinstance(raw_cti, dict) else {}
                    exp_tbs_map: dict[str, Any] = raw_tbs if isinstance(raw_tbs, dict) else {}
                    exp_reg_map: dict[str, Any] = raw_reg if isinstance(raw_reg, dict) else {}
                    exp_env_map: dict[str, Any] = raw_env if isinstance(raw_env, dict) else {}
                    check(sel_cti == exp_cti_map.get(pool_name), f"pool {pool_name} cti selection matches expected")
                    check(sel_tbs == exp_tbs_map.get(pool_name), f"pool {pool_name} tbs selection matches expected")
                    check(sel_reg == exp_reg_map.get(pool_name), f"pool {pool_name} as_registered selection matches expected")
                    check(sel_env == exp_env_map.get(pool_name), f"pool {pool_name} envelope_bytes_held selection matches expected")

    if as_json:
        print(
            json.dumps(
                {
                    "ok": failed == 0,
                    "failed": failed,
                    "checks": len(lines),
                    "strict": strict,
                    "triad_sha256": triad_sha256,
                    "statements": statements_out,
                },
                indent=2,
            )
        )
    else:
        for line in lines:
            print(line)
        print(f"{'FAILED' if failed else 'ALL OK'}: {failed} check(s) failed ({len(lines)} checks)")
    return 1 if failed else 0


def _parse_single_sha256_citation_value(found: bool, val: Any) -> tuple[str, bytes | None]:
    if not found:
        return "ABSENT", None
    if not isinstance(val, list) or len(val) != 1:
        return "MALFORMED", None
    entry = val[0]
    if not isinstance(entry, dict):
        return "MALFORMED", None
    ok_alg, alg_v = _get_int_key(entry, 1)
    ok_dig, dig_v = _get_int_key(entry, 2)
    if (
        len(entry) != 2
        or not ok_alg
        or not ok_dig
        or type(alg_v) is not int
        or alg_v != SHA256_COSE_ALG
        or not isinstance(dig_v, bytes)
        or len(dig_v) != 32
    ):
        return "MALFORMED", None
    return "ONE", dig_v


def _extract_single_sha256_citation(header_map: dict[Any, Any], label: int) -> tuple[str, bytes | None]:
    has_lbl, val = _get_int_key(header_map, label)
    return _parse_single_sha256_citation_value(has_lbl, val)


def _extract_single_sha256_citation_tstr(payload_map: dict[Any, Any], key: str) -> tuple[str, bytes | None]:
    has_key, val = _get_str_key(payload_map, key)
    return _parse_single_sha256_citation_value(has_key, val)


def _classify_section6_payload(
    protected_map: dict[Any, Any],
    unprotected_map: dict[Any, Any],
    payload: bytes | None,
    inspectable_ct: str | None,
    payload_citation_key: str | None,
    strict: bool,
) -> str:
    for forbidden_unprot in (CONTENT_TYPE, HASH_ENVELOPE_ALG, HASH_ENVELOPE_PREIMAGE_CT, HASH_ENVELOPE_LOCATION):
        if _get_int_key(unprotected_map, forbidden_unprot)[0]:
            return "not_covered"

    has_258, val_258 = _get_int_key(protected_map, HASH_ENVELOPE_ALG)
    if payload is None:
        if has_258:
            return "not_covered"
        return "detached_signing_input_unavailable"

    if has_258:
        has_ct_prot, _ = _get_int_key(protected_map, CONTENT_TYPE)
        has_259, val_259 = _get_int_key(protected_map, HASH_ENVELOPE_PREIMAGE_CT)
        preimage_ct_ok = has_259 and (
            (isinstance(val_259, str) and bool(val_259)) or (type(val_259) is int and val_259 >= 0)
        )
        has_260, val_260 = _get_int_key(protected_map, HASH_ENVELOPE_LOCATION)
        location_ok = (not has_260) or isinstance(val_260, str)
        if (
            type(val_258) is int
            and val_258 == SHA256_COSE_ALG
            and isinstance(payload, bytes)
            and len(payload) == 32
            and not has_ct_prot
            and preimage_ct_ok
            and location_ok
        ):
            return "hash_payload_with_preimage_unavailable"
        return "not_covered"

    if not isinstance(payload, bytes):
        return "not_covered"

    has_ct, ct_v = _get_int_key(protected_map, CONTENT_TYPE)
    if has_ct and isinstance(ct_v, str) and inspectable_ct is not None and ct_v == inspectable_ct:
        try:
            decoded = parse_cbor_exact(payload, strict=strict)
        except Malformed:
            return "not_covered"
        if not isinstance(decoded.value, dict):
            return "not_covered"
        if payload_citation_key is not None and _get_str_key(decoded.value, payload_citation_key)[0]:
            return "inspected_with_citation"
        return "inspected_no_citation"

    if has_ct and ct_v == "application/octet-stream":
        if len(payload) == 0:
            return "not_covered"
        try:
            parse_cbor_exact(payload, strict=False)
        except Malformed:
            return "attached_opaque"
        return "not_covered"

    return "not_covered"


def _report_section6_carrier(
    selected_carrier: str,
    payload_state: str,
    sig_verified: bool,
    prot_state: str,
    prot_digest: bytes | None,
    unprot_present: bool,
    target_digest: bytes,
    payload_citation_state: str = "ABSENT",
    payload_digest: bytes | None = None,
    exclusive_carriage: bool = True,
) -> dict[str, str]:
    unprot_status = "PRESENT_IGNORED_AND_REPORTED" if unprot_present else "ABSENT"
    if prot_state == "ABSENT":
        prot_status = "ABSENT"
    elif prot_state == "ONE":
        prot_status = "AUTHENTICATED" if sig_verified else "READ_BUT_UNAUTHENTICATED"
    else:
        prot_status = "MALFORMED"

    if selected_carrier == "protected_header" and prot_state == "ONE" and prot_digest is not None and sig_verified:
        auth_match = "MATCHES" if prot_digest == target_digest else "DOES_NOT_MATCH"
        scope = "PROTECTED_HEADER_CITATION_ONLY"
    elif (
        selected_carrier == "payload"
        and payload_state == "inspected_with_citation"
        and payload_citation_state == "ONE"
        and payload_digest is not None
        and sig_verified
    ):
        auth_match = "MATCHES" if payload_digest == target_digest else "DOES_NOT_MATCH"
        scope = "PAYLOAD_CITATION_ONLY"
    else:
        auth_match = "NOT_EVALUATED"
        scope = "NONE"

    unobservable_states = {
        "attached_opaque",
        "hash_payload_with_preimage_unavailable",
        "detached_signing_input_unavailable",
    }
    if selected_carrier == "protected_header":
        if prot_state == "ABSENT":
            carriage = "NONCONFORMING_MISSING_REQUIRED_CITATION"
        elif prot_state == "ONE":
            if payload_state == "inspected_no_citation" and sig_verified:
                carriage = "CONFORMING"
            elif payload_state == "inspected_with_citation" and sig_verified:
                if exclusive_carriage:
                    carriage = (
                        "NONCONFORMING_DUPLICATE_CARRIAGE"
                        if (
                            payload_citation_state == "ONE"
                            and prot_digest is not None
                            and prot_digest == payload_digest
                        )
                        else "NONCONFORMING_CONFLICTING_CARRIAGE"
                    )
                else:
                    carriage = "CONFORMING"
            elif payload_state in unobservable_states:
                carriage = "INDETERMINATE"
            else:
                carriage = "INVALID"
        else:
            carriage = "MALFORMED"
    elif selected_carrier == "payload":
        if payload_state == "inspected_no_citation":
            carriage = "NONCONFORMING_MISSING_REQUIRED_CITATION"
        elif payload_state == "inspected_with_citation" and payload_citation_state == "ONE" and sig_verified:
            if prot_state == "ABSENT":
                carriage = "CONFORMING"
            elif prot_state == "ONE":
                if exclusive_carriage:
                    carriage = (
                        "NONCONFORMING_DUPLICATE_CARRIAGE"
                        if (prot_digest is not None and prot_digest == payload_digest)
                        else "NONCONFORMING_CONFLICTING_CARRIAGE"
                    )
                else:
                    carriage = "CONFORMING"
            else:
                carriage = "MALFORMED"
        elif payload_state in unobservable_states:
            carriage = "INDETERMINATE"
        else:
            carriage = "INVALID"
    else:
        carriage = "INVALID"

    return {
        "whole_statement_carriage": carriage,
        "authenticated_selected_citation_match": auth_match,
        "match_scope": scope,
        "protected_header_citation": prot_status,
        "unprotected_citation": unprot_status,
    }


PAIR_PLACEMENT_SPECS: list[tuple[str, str, str]] = [
    ("opaque_attached_payload_scoped_match", "protected_header", "attached_opaque"),
    ("detached_signing_input_unavailable_header_read_only", "protected_header", "detached_signing_input_unavailable"),
]

REMAINING_PLACEMENT_SPECS: list[tuple[str, str, str]] = [
    ("hash_envelope_preimage_unavailable_scoped_match", "protected_header", "hash_payload_with_preimage_unavailable"),
    ("opaque_attached_payload_scoped_mismatch", "protected_header", "attached_opaque"),
    ("selected_payload_unavailable", "payload", "detached_signing_input_unavailable"),
    ("selected_payload_inspected_and_citation_absent", "payload", "inspected_no_citation"),
    ("unprotected_only_matches_bytes_but_is_not_used", "protected_header", "inspected_no_citation"),
    ("protected_reference_and_inspected_payload_has_no_citation", "protected_header", "inspected_no_citation"),
]

EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS: list[tuple[str, str, str]] = [
    ("selected_payload_inspected_and_citation_matches", "payload", "inspected_with_citation"),
    ("dual_carrier_same_citation_under_exclusive_carriage", "protected_header", "inspected_with_citation"),
    ("selected_payload_match_with_tampered_unprotected_header", "payload", "inspected_with_citation"),
    ("dual_carrier_conflicting_citations_under_exclusive_carriage", "protected_header", "inspected_with_citation"),
    ("noncanonical_cbor_carrier_rejected_strict", "payload", "noncanonical_cbor_rejected"),
    ("section13_protected_ref_visible_payload_withheld", "protected_header", "detached_signing_input_unavailable"),
]


def cmd_verify_placement(placement_path: Path, as_json: bool = False, strict: bool = True) -> int:
    failed = 0
    lines: list[str] = []

    def check(ok: bool, text: str) -> None:
        nonlocal failed
        lines.append(("OK   " if ok else "FAIL ") + text)
        failed += not ok

    vec_sha256 = ""
    doc: Any = None
    try:
        safe_placement_path = _validate_cli_path(placement_path)
        raw_json = safe_placement_path.read_bytes()
    except (OSError, ValueError) as exc:
        check(False, f"placement vector file unreadable: {exc}")
        raw_json = None

    if raw_json is not None:
        vec_sha256 = hashlib.sha256(raw_json).hexdigest()
        try:
            doc = json.loads(raw_json.decode("utf-8"), object_pairs_hook=no_duplicate_members)
        except (UnicodeDecodeError, json.JSONDecodeError, Malformed) as exc:
            check(False, f"placement JSON invalid: {exc}")
            doc = None
        else:
            if not isinstance(doc, dict):
                check(False, "placement JSON root must be an object")
                doc = None

    cases_summary: dict[str, dict[str, Any]] = {}
    if isinstance(doc, dict):
        key_info = doc.get("test_only_key")
        if not isinstance(key_info, dict):
            check(False, "test_only_key must be a JSON object")
            key_info = {}
        seed_label = key_info.get("seed_label_ascii")
        seed_hex = key_info.get("seed_hex")
        pub_raw_hex = key_info.get("public_key_raw_hex")
        pub_pem = key_info.get("public_key_pem")
        check(
            all(isinstance(v, str) and bool(v) for v in (seed_label, seed_hex, pub_raw_hex, pub_pem)),
            "test_only_key fields are non-empty strings",
        )

        vk: Ed25519PublicKey | None = None
        if (
            isinstance(seed_label, str)
            and isinstance(seed_hex, str)
            and isinstance(pub_raw_hex, str)
            and isinstance(pub_pem, str)
        ):
            try:
                check(
                    seed_hex == hashlib.sha256(seed_label.encode("ascii")).hexdigest(),
                    "seed_hex matches SHA-256 of seed_label_ascii",
                )
                sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
                derived_raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                check(derived_raw == pub_raw_hex, "public_key_raw_hex derived from seed")
                loaded_pem = load_pem_public_key(pub_pem.encode("ascii"))
                if isinstance(loaded_pem, Ed25519PublicKey):
                    pem_raw = loaded_pem.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                    check(pem_raw == pub_raw_hex, "public_key_pem matches public_key_raw_hex")
                    vk = loaded_pem
                else:
                    check(False, "public_key_pem is not Ed25519")
            except Exception as exc:  # noqa: BLE001
                check(False, f"test_only_key parse/derivation failed: {exc}")

        art_utf8 = doc.get("cited_artifact_utf8")
        art_sha_hex = doc.get("cited_artifact_sha256_hex")
        target_digest: bytes | None = None
        if isinstance(art_utf8, str) and isinstance(art_sha_hex, str) and len(art_sha_hex) == 64:
            try:
                target_digest = bytes.fromhex(art_sha_hex)
            except ValueError:
                target_digest = None
            try:
                art_bytes = art_utf8.encode("utf-8")
            except UnicodeEncodeError:
                art_bytes = None
            check(
                target_digest is not None
                and art_bytes is not None
                and hashlib.sha256(art_bytes).hexdigest() == art_sha_hex,
                "cited_artifact_sha256_hex matches SHA-256 of cited_artifact_utf8",
            )
        else:
            check(False, "cited_artifact_utf8 and 64-hex cited_artifact_sha256_hex are required")

        cases = doc.get("cases")
        cases_by_id: dict[str, dict[str, Any]] = {}
        unique_case_ids = True
        if isinstance(cases, list) and all(isinstance(c, dict) for c in cases):
            for c in cases:
                cid = c.get("id")
                if isinstance(cid, str) and cid not in cases_by_id:
                    cases_by_id[cid] = c
                else:
                    unique_case_ids = False
        else:
            unique_case_ids = False

        pair_ids = [spec[0] for spec in PAIR_PLACEMENT_SPECS]
        remaining_ids = [spec[0] for spec in REMAINING_PLACEMENT_SPECS]
        exclusive_ids = [spec[0] for spec in EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS]
        vector_set: str | None = None
        active_specs: list[tuple[str, str, str]] = []
        if unique_case_ids and set(cases_by_id.keys()) == set(pair_ids) and len(cases_by_id) == 2:
            vector_set = "pair"
            active_specs = PAIR_PLACEMENT_SPECS
            check(True, "cases contains the exact two Section 6 carrier-placement pair cases")
        elif unique_case_ids and set(cases_by_id.keys()) == set(remaining_ids) and len(cases_by_id) == 6:
            vector_set = "remaining"
            active_specs = REMAINING_PLACEMENT_SPECS
            check(True, "cases contains the exact six Section 6 carrier-placement remaining cases")
        elif unique_case_ids and set(cases_by_id.keys()) == set(exclusive_ids) and len(cases_by_id) == 6:
            vector_set = "exclusive_followup"
            active_specs = EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS
            check(True, "cases contains the exact six Section 6 exclusive-carriage follow-up cases")
        else:
            check(False, "cases must match the exact pair, remaining, or exclusive_followup Section 6 set")

        other_digest: bytes | None = None
        if vector_set in ("remaining", "exclusive_followup"):
            other_utf8 = doc.get("other_artifact_utf8")
            other_sha_hex = doc.get("other_artifact_sha256_hex")
            if isinstance(other_utf8, str) and isinstance(other_sha_hex, str) and len(other_sha_hex) == 64:
                try:
                    other_digest = bytes.fromhex(other_sha_hex)
                except ValueError:
                    other_digest = None
                try:
                    other_bytes = other_utf8.encode("utf-8")
                except UnicodeEncodeError:
                    other_bytes = None
                check(
                    other_digest is not None
                    and other_bytes is not None
                    and hashlib.sha256(other_bytes).hexdigest() == other_sha_hex
                    and (target_digest is None or other_digest != target_digest),
                    "other_artifact_sha256_hex matches SHA-256 of other_artifact_utf8 and differs from cited artifact",
                )
            else:
                check(False, "other_artifact_utf8 and 64-hex other_artifact_sha256_hex are required")

        prof = doc.get("profile_for_these_cases")
        citation_label: int | None = None
        inspectable_ct: str | None = None
        payload_citation_key: str | None = None
        if isinstance(prof, dict):
            raw_lbl = prof.get("citation_header_label")
            if type(raw_lbl) is int and raw_lbl <= -65537:
                citation_label = raw_lbl
            check(
                citation_label is not None,
                f"citation_header_label is in COSE private-use range (<= -65537): {raw_lbl!r}",
            )
            if vector_set == "pair":
                check(
                    prof.get("selected_carrier") == "protected_header" and prof.get("exclusive_carriage") is True,
                    "profile_for_these_cases selects exclusive protected_header carriage",
                )
            elif vector_set in ("remaining", "exclusive_followup"):
                raw_ict = prof.get("inspectable_content_type")
                raw_pck = prof.get("payload_citation_key")
                if isinstance(raw_ict, str) and raw_ict:
                    inspectable_ct = raw_ict
                if isinstance(raw_pck, str) and raw_pck:
                    payload_citation_key = raw_pck
                check(
                    prof.get("exclusive_carriage") is True
                    and inspectable_ct == "application/cbor"
                    and payload_citation_key == "x-refs",
                    "profile_for_these_cases defines exclusive carriage, inspectable_content_type, and payload_citation_key",
                )
                if vector_set == "exclusive_followup":
                    check(
                        prof.get("deterministic_cbor_payloads") is True,
                        "profile_for_these_cases sets deterministic_cbor_payloads=true",
                    )
            else:
                check(prof.get("exclusive_carriage") is True, "profile_for_these_cases sets exclusive_carriage=true")
        else:
            check(False, "profile_for_these_cases must be a JSON object")

        parsed_cases: dict[str, ParsedSign1] = {}
        ctis: dict[str, bytes] = {}
        iss_vals: set[str] = set()
        sub_vals: set[str] = set()
        cited_digests: dict[str, bytes] = {}

        for cid, exp_carrier, exp_pl_state in active_specs:
            cobj = cases_by_id.get(cid)
            if not isinstance(cobj, dict):
                check(False, f"{cid}: case missing")
                continue
            stmt_hex = cobj.get("statement_hex")
            given = cobj.get("given")
            expected = cobj.get("expected")
            if not isinstance(stmt_hex, str) or not isinstance(given, dict) or not isinstance(expected, dict):
                check(False, f"{cid}: statement_hex, given, and expected are required")
                continue
            try:
                raw = bytes.fromhex(stmt_hex)
            except ValueError as exc:
                check(False, f"{cid}: invalid statement_hex: {exc}")
                continue

            if cid == "noncanonical_cbor_carrier_rejected_strict":
                given_ok = (
                    set(given.keys()) == {"selected_carrier", "payload_state"}
                    and given.get("selected_carrier") == exp_carrier
                    and given.get("payload_state") == exp_pl_state
                )
                check(given_ok, f"{cid}: given matches {exp_carrier} + {exp_pl_state}")
                strict_rejected = False
                try:
                    open_sign1(raw, strict=True)
                except Malformed:
                    strict_rejected = True
                check(strict_rejected, f"{cid}: strict RFC 8949 Section 4.2.1 decoder rejects non-minimal CBOR")
                try:
                    s_perm = open_sign1(raw, strict=False)
                except Malformed as exc:
                    check(False, f"{cid}: permissive control decode failed: {exc}")
                    continue
                ok_cwt_p, cwt_p = _get_int_key(s_perm.protected_map, CWT_CLAIMS)
                if ok_cwt_p and isinstance(cwt_p, dict):
                    ok_iss_p, iss_p = _get_int_key(cwt_p, ISS)
                    ok_sub_p, sub_p = _get_int_key(cwt_p, SUB)
                    ok_cti_p, cti_p = _get_int_key(cwt_p, CTI)
                    claims_ok_p = (
                        ok_iss_p
                        and isinstance(iss_p, str)
                        and ok_sub_p
                        and isinstance(sub_p, str)
                        and ok_cti_p
                        and isinstance(cti_p, bytes)
                        and bool(cti_p)
                    )
                    check(claims_ok_p, f"{cid}: CWT claims carry iss, sub, and non-empty bstr cti")
                    if claims_ok_p and isinstance(iss_p, str) and isinstance(sub_p, str) and isinstance(cti_p, bytes):
                        iss_vals.add(iss_p)
                        sub_vals.add(sub_p)
                        ctis[cid] = cti_p
                else:
                    check(False, f"{cid}: CWT claims map (label 15) missing")
                pl_perm_ok = isinstance(s_perm.payload, bytes) and len(s_perm.payload) > 0
                check(pl_perm_ok, f"{cid}: attached signing input present")
                if vk is not None and pl_perm_ok and isinstance(s_perm.payload, bytes):
                    check(
                        signature_ok(vk, s_perm.signature, to_be_signed(s_perm.protected, s_perm.payload, b"")),
                        f"{cid}: permissive control confirms Ed25519 signature over non-canonical bytes",
                    )
                computed = {
                    "whole_statement_carriage": "REJECTED_NONCANONICAL_CBOR",
                    "authenticated_selected_citation_match": "NOT_EVALUATED",
                    "match_scope": "NONE",
                    "protected_header_citation": "NOT_EVALUATED",
                    "unprotected_citation": "NOT_EVALUATED",
                }
                req_fields = (
                    "whole_statement_carriage",
                    "authenticated_selected_citation_match",
                    "match_scope",
                    "protected_header_citation",
                    "unprotected_citation",
                )
                check(
                    set(expected.keys()) == set(req_fields),
                    f"{cid}: expected object has exact 5 Section 6 reporting fields",
                )
                for field in req_fields:
                    check(computed.get(field) == expected.get(field), f"{cid}: {field} == {expected.get(field)!r}")
                cases_summary[cid] = {"size_bytes": len(raw), "computed": computed}
                continue

            try:
                s = open_sign1(raw, strict=strict)
                check(s.tagged, f"{cid}: decoded strict RFC 8949 Tag 18 COSE_Sign1 ({len(raw)}B)")
            except (ValueError, Malformed) as exc:
                check(False, f"{cid}: COSE_Sign1 decode failed: {exc}")
                continue
            parsed_cases[cid] = s

            given_ok = (
                set(given.keys()) == {"selected_carrier", "payload_state"}
                and given.get("selected_carrier") == exp_carrier
                and given.get("payload_state") == exp_pl_state
            )
            check(given_ok, f"{cid}: given matches {exp_carrier} + {exp_pl_state}")

            ok_alg, alg_v = _get_int_key(s.protected_map, ALG)
            check(ok_alg and type(alg_v) is int and alg_v == EDDSA, f"{cid}: protected header alg == EdDSA (-8)")

            if cid == "hash_envelope_preimage_unavailable_scoped_match":
                ok_259, val_259 = _get_int_key(s.protected_map, HASH_ENVELOPE_PREIMAGE_CT)
                check(
                    ok_259 and val_259 == "application/octet-stream" and not _get_int_key(s.protected_map, CONTENT_TYPE)[0],
                    f"{cid}: RFC 9995 hash envelope sets label 259=application/octet-stream and omits label 3",
                )
            elif cid in {"opaque_attached_payload_scoped_match", "detached_signing_input_unavailable_header_read_only", "opaque_attached_payload_scoped_mismatch"}:
                ok_ct, ct_v = _get_int_key(s.protected_map, CONTENT_TYPE)
                check(
                    ok_ct and ct_v == "application/octet-stream",
                    f"{cid}: protected header content_type == application/octet-stream",
                )
            else:
                ok_ct, ct_v = _get_int_key(s.protected_map, CONTENT_TYPE)
                check(
                    ok_ct and ct_v == inspectable_ct,
                    f"{cid}: protected header content_type == {inspectable_ct!r}",
                )

            observed_pl_state = _classify_section6_payload(
                s.protected_map,
                s.unprotected,
                s.payload,
                inspectable_ct,
                payload_citation_key,
                strict=strict,
            )
            check(
                observed_pl_state == exp_pl_state,
                f"{cid}: signed bytes classify payload state as {exp_pl_state} (observed={observed_pl_state})",
            )

            ok_cwt, cwt_v = _get_int_key(s.protected_map, CWT_CLAIMS)
            if ok_cwt and isinstance(cwt_v, dict):
                ok_iss, iss_v = _get_int_key(cwt_v, ISS)
                ok_sub, sub_v = _get_int_key(cwt_v, SUB)
                ok_cti, cti_v = _get_int_key(cwt_v, CTI)
                check(
                    ok_iss
                    and isinstance(iss_v, str)
                    and ok_sub
                    and isinstance(sub_v, str)
                    and ok_cti
                    and isinstance(cti_v, bytes)
                    and bool(cti_v),
                    f"{cid}: CWT claims carry iss, sub, and non-empty bstr cti",
                )
                if isinstance(iss_v, str):
                    iss_vals.add(iss_v)
                if isinstance(sub_v, str):
                    sub_vals.add(sub_v)
                if isinstance(cti_v, bytes):
                    ctis[cid] = cti_v
            else:
                check(False, f"{cid}: CWT claims map (label 15) missing")

            prot_state, prot_dig = (
                _extract_single_sha256_citation(s.protected_map, citation_label)
                if citation_label is not None
                else ("ABSENT", None)
            )
            unprot_state, unprot_dig = (
                _extract_single_sha256_citation(s.unprotected, citation_label)
                if citation_label is not None
                else ("ABSENT", None)
            )
            unprot_present = citation_label is not None and _get_int_key(s.unprotected, citation_label)[0]

            check(prot_state in ("ABSENT", "ONE"), f"{cid}: protected header citation is ABSENT or ONE ({prot_state})")
            check(
                unprot_state in ("ABSENT", "ONE"),
                f"{cid}: unprotected header citation is ABSENT or ONE ({unprot_state})",
            )

            if cid in {
                "unprotected_only_matches_bytes_but_is_not_used",
                "selected_payload_match_with_tampered_unprotected_header",
            }:
                exp_unprot_dig = (
                    other_digest
                    if cid == "selected_payload_match_with_tampered_unprotected_header"
                    else target_digest
                )
                check(
                    len(s.unprotected) == 1 and unprot_state == "ONE" and exp_unprot_dig is not None and unprot_dig == exp_unprot_dig,
                    f"{cid}: unprotected header carries only the SHA-256 citation",
                )
            else:
                check(len(s.unprotected) == 0, f"{cid}: unprotected header is empty")

            payload_cit_state, payload_cit_dig = ("ABSENT", None)
            if (
                observed_pl_state == "inspected_with_citation"
                and isinstance(s.payload, bytes)
                and payload_citation_key is not None
            ):
                pl_dec = parse_cbor_exact(s.payload, strict=strict)
                if isinstance(pl_dec.value, dict):
                    payload_cit_state, payload_cit_dig = _extract_single_sha256_citation_tstr(
                        pl_dec.value, payload_citation_key
                    )
                check(
                    payload_cit_state == "ONE",
                    f"{cid}: inspected payload carries ONE SHA-256 citation under {payload_citation_key!r}",
                )
                if cid == "dual_carrier_same_citation_under_exclusive_carriage":
                    check(
                        target_digest is not None and payload_cit_dig == target_digest,
                        f"{cid}: dual-carrier payload citation matches cited artifact digest",
                    )
                elif cid == "dual_carrier_conflicting_citations_under_exclusive_carriage":
                    check(
                        other_digest is not None and payload_cit_dig == other_digest and payload_cit_dig != target_digest,
                        f"{cid}: dual-carrier payload citation matches other_artifact (conflicts with protected)",
                    )

            if cid in {
                "opaque_attached_payload_scoped_match",
                "detached_signing_input_unavailable_header_read_only",
                "hash_envelope_preimage_unavailable_scoped_match",
                "protected_reference_and_inspected_payload_has_no_citation",
                "dual_carrier_same_citation_under_exclusive_carriage",
                "dual_carrier_conflicting_citations_under_exclusive_carriage",
                "section13_protected_ref_visible_payload_withheld",
            }:
                check(
                    prot_state == "ONE" and target_digest is not None and prot_dig == target_digest,
                    f"{cid}: protected header carries ONE SHA-256 citation matching cited artifact",
                )
                if prot_dig is not None:
                    cited_digests[cid] = prot_dig
            elif cid == "opaque_attached_payload_scoped_mismatch":
                check(
                    prot_state == "ONE"
                    and other_digest is not None
                    and prot_dig == other_digest
                    and prot_dig != target_digest,
                    f"{cid}: protected header carries ONE SHA-256 citation matching other_artifact (not cited artifact)",
                )
            else:
                check(prot_state == "ABSENT", f"{cid}: protected header citation is ABSENT")

            sig_verified = False
            if exp_pl_state == "detached_signing_input_unavailable":
                check(s.payload is None, f"{cid}: payload element is CBOR nil (detached)")
                if vk is not None:
                    check(
                        not signature_ok(vk, s.signature, to_be_signed(s.protected, b"", b"")),
                        f"{cid}: signature fails over empty detached payload b''",
                    )
                    check(
                        not signature_ok(vk, s.signature, to_be_signed(s.protected, b"\x00" * 32, b"")),
                        f"{cid}: signature fails over wrong all-zero detached payload",
                    )
                else:
                    check(False, f"{cid}: verifier key unavailable")
            else:
                check(
                    isinstance(s.payload, bytes) and len(s.payload) > 0,
                    f"{cid}: attached payload present ({len(s.payload) if s.payload else 0}B)",
                )
                if vk is not None and isinstance(s.payload, bytes):
                    tbs = to_be_signed(s.protected, s.payload, b"")
                    sig_verified = signature_ok(vk, s.signature, tbs)
                    check(sig_verified, f"{cid}: Ed25519 signature valid over raw protected + attached payload")
                    if prot_state == "ONE" and prot_dig is not None:
                        if prot_dig in s.protected:
                            pos = s.protected.index(prot_dig)
                            tampered_p = bytearray(s.protected)
                            tampered_p[pos] ^= 0x01
                            check(
                                not signature_ok(vk, s.signature, to_be_signed(bytes(tampered_p), s.payload, b"")),
                                f"{cid}: signature fails when 1 bit of protected citation digest flips",
                            )
                        else:
                            check(False, f"{cid}: could not locate citation digest bytes in raw protected header")
                    if (
                        cid
                        in {
                            "unprotected_only_matches_bytes_but_is_not_used",
                            "selected_payload_match_with_tampered_unprotected_header",
                        }
                    ):
                        exp_unprot_dig = (
                            other_digest
                            if cid == "selected_payload_match_with_tampered_unprotected_header"
                            else target_digest
                        )
                        if exp_unprot_dig is not None:
                            u_start, u_end = s.unprotected_span
                            rel_pos = raw[u_start:u_end].find(exp_unprot_dig)
                            malleable_ok = False
                            if rel_pos >= 0 and prot_state == "ABSENT":
                                tampered_raw = bytearray(raw)
                                tampered_raw[u_start + rel_pos] ^= 0x01
                                try:
                                    s_tampered = open_sign1(bytes(tampered_raw), strict=strict)
                                except Malformed:
                                    s_tampered = None
                                if (
                                    s_tampered is not None
                                    and s_tampered.protected == s.protected
                                    and s_tampered.unprotected != s.unprotected
                                    and s_tampered.payload == s.payload
                                    and isinstance(s_tampered.payload, bytes)
                                ):
                                    malleable_ok = signature_ok(
                                        vk,
                                        s_tampered.signature,
                                        to_be_signed(s_tampered.protected, s_tampered.payload, b""),
                                    )
                            check(
                                malleable_ok,
                                f"{cid}: signature still verifies when 1 bit of unprotected citation flips (malleability control)",
                            )
                else:
                    check(False, f"{cid}: verifier key or attached payload unavailable")

            if target_digest is not None and given_ok and observed_pl_state == exp_pl_state:
                computed = _report_section6_carrier(
                    str(given["selected_carrier"]),
                    observed_pl_state,
                    sig_verified,
                    prot_state,
                    prot_dig,
                    unprot_present,
                    target_digest,
                    payload_citation_state=payload_cit_state,
                    payload_digest=payload_cit_dig,
                    exclusive_carriage=bool(isinstance(prof, dict) and prof.get("exclusive_carriage", True)),
                )
                req_fields = (
                    "whole_statement_carriage",
                    "authenticated_selected_citation_match",
                    "match_scope",
                    "protected_header_citation",
                    "unprotected_citation",
                )
                check(
                    set(expected.keys()) == set(req_fields),
                    f"{cid}: expected object has exact 5 Section 6 reporting fields",
                )
                for field in req_fields:
                    check(
                        computed.get(field) == expected.get(field),
                        f"{cid}: {field} == {expected.get(field)!r}",
                    )
                cases_summary[cid] = {"size_bytes": len(raw), "computed": computed}
            else:
                check(False, f"{cid}: reporting fields not computed because payload state or target digest check failed")

        if vector_set == "pair":
            check(len(ctis) == 2 and len(set(ctis.values())) == 2, "Case A and Case B have distinct cti values")
            check(len(iss_vals) == 1 and len(sub_vals) == 1, "Case A and Case B share identical iss and sub")
            check(
                len(cited_digests) == 2 and len(set(cited_digests.values())) == 1,
                "Case A and Case B cite identical artifact SHA-256 digest",
            )
        elif vector_set in ("remaining", "exclusive_followup"):
            check(len(ctis) == 6 and len(set(ctis.values())) == 6, "all six statements have distinct cti values")
            check(len(iss_vals) == 1 and len(sub_vals) == 1, "all six statements share identical iss and sub")

        # Post-evaluation reviewer controls using generator_disclosure (never fed into case evaluation)
        gd = doc.get("generator_disclosure")
        if (
            isinstance(gd, dict)
            and isinstance(gd.get("detached_payload_hex"), str)
            and isinstance(gd.get("detached_payload_sha256_hex"), str)
        ):
            try:
                det_bytes = bytes.fromhex(gd["detached_payload_hex"])
            except ValueError:
                det_bytes = None
            check(
                det_bytes is not None and sha256_hex(det_bytes) == gd["detached_payload_sha256_hex"],
                "control: disclosed detached bytes match generator_disclosure.detached_payload_sha256_hex",
            )
            if vector_set == "pair":
                sa = parsed_cases.get("opaque_attached_payload_scoped_match")
                sb = parsed_cases.get("detached_signing_input_unavailable_header_read_only")
                if vk is not None and det_bytes is not None and sa is not None and sb is not None:
                    check(
                        signature_ok(vk, sb.signature, to_be_signed(sb.protected, det_bytes, b"")),
                        "control: Case B signature is cryptographically valid over disclosed detached bytes",
                    )
                    check(
                        not signature_ok(vk, sa.signature, to_be_signed(sa.protected, det_bytes, b"")),
                        "control: Case A signature fails when payload is swapped with Case B detached bytes",
                    )
                else:
                    check(False, "control: missing key, detached bytes, or parsed cases")
            elif vector_set == "remaining":
                sc1 = parsed_cases.get("hash_envelope_preimage_unavailable_scoped_match")
                sc3 = parsed_cases.get("selected_payload_unavailable")
                sc4 = parsed_cases.get("selected_payload_inspected_and_citation_absent")
                if vk is not None and det_bytes is not None and sc3 is not None and sc4 is not None:
                    check(
                        signature_ok(vk, sc3.signature, to_be_signed(sc3.protected, det_bytes, b"")),
                        "control: C3 signature is cryptographically valid over disclosed detached bytes",
                    )
                    check(
                        not signature_ok(vk, sc4.signature, to_be_signed(sc4.protected, det_bytes, b"")),
                        "control: C4 signature fails when payload is swapped with C3 detached bytes",
                    )
                    try:
                        hidden_item = parse_cbor_exact(det_bytes, strict=strict)
                        hidden_val = hidden_item.value
                    except Malformed:
                        hidden_val = None
                    if isinstance(hidden_val, dict) and payload_citation_key is not None:
                        st_h, dig_h = _extract_single_sha256_citation_tstr(hidden_val, payload_citation_key)
                    else:
                        st_h, dig_h = ("MALFORMED", None)
                    check(
                        st_h == "ONE" and target_digest is not None and dig_h == target_digest,
                        "control: disclosed C3 detached CBOR payload carries one citation of cited artifact under payload_citation_key",
                    )
                else:
                    check(False, "control: missing key, detached bytes, or parsed C3/C4 cases")

                pre_hex = gd.get("hash_envelope_preimage_hex")
                pre_sha = gd.get("hash_envelope_preimage_sha256_hex")
                if isinstance(pre_hex, str) and isinstance(pre_sha, str) and sc1 is not None:
                    try:
                        pre_bytes = bytes.fromhex(pre_hex)
                    except ValueError:
                        pre_bytes = None
                    check(
                        pre_bytes is not None
                        and sha256_hex(pre_bytes) == pre_sha
                        and sc1.payload is not None
                        and hashlib.sha256(pre_bytes).digest() == sc1.payload,
                        "control: C1 hash-envelope payload equals SHA-256 of disclosed preimage",
                    )
                else:
                    check(False, "control: generator_disclosure.hash_envelope_preimage_hex/sha256_hex and C1 required")
            elif vector_set == "exclusive_followup":
                sc8d = parsed_cases.get("section13_protected_ref_visible_payload_withheld")
                sc7 = parsed_cases.get("selected_payload_inspected_and_citation_matches")
                if vk is not None and det_bytes is not None and sc8d is not None and sc7 is not None:
                    check(
                        signature_ok(vk, sc8d.signature, to_be_signed(sc8d.protected, det_bytes, b"")),
                        "control: C8d signature is cryptographically valid over disclosed detached bytes",
                    )
                    check(
                        not signature_ok(vk, sc7.signature, to_be_signed(sc7.protected, det_bytes, b"")),
                        "control: C7 signature fails when payload is swapped with C8d detached bytes",
                    )
                else:
                    check(False, "control: missing key, detached bytes, or parsed C7/C8d cases")
        else:
            check(False, "generator_disclosure.detached_payload_hex and sha256_hex are required")

    if as_json:
        print(
            json.dumps(
                {
                    "ok": failed == 0,
                    "failed": failed,
                    "checks": len(lines),
                    "strict_canonical": strict,
                    "vector_sha256": vec_sha256,
                    "cases": cases_summary,
                    "lines": lines,
                },
                indent=2,
            )
        )
    else:
        for line in lines:
            print(line)
        print(f"{'ALL OK' if failed == 0 else 'FAILED'}: {failed} check(s) failed ({len(lines)} checks)")
    return 0 if failed == 0 else 1


def cmd_inspect_batch(strict: bool = True) -> int:
    for raw_line in sys.stdin:
        hx = raw_line.strip()
        if not hx:
            continue
        try:
            raw = bytes.fromhex(hx)
            s = open_sign1(raw, strict=strict)
            tbs_digest = sha256_hex(to_be_signed(s.protected, s.payload)) if s.payload is not None else None
            res: dict[str, Any] = {
                "ok": True,
                "tagged": s.tagged,
                "sha256_whole": sha256_hex(raw),
                "sha256_tbs": tbs_digest,
            }
            if s.tagged:
                res["sha256_raw_splice_0xa0"] = sha256_hex(s.raw_splice_0xa0())
                res["sha256_canonical_0xa0"] = sha256_hex(s.canonical_reencode_0xa0())
            else:
                res["sha256_raw_splice_0xa0"] = None
                res["sha256_canonical_0xa0"] = None
        except (ValueError, Malformed) as exc:
            res = {"ok": False, "err": str(exc)}
        print(json.dumps(res, separators=(",", ":")))
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print(
            "Usage: verify_cleanroom.py <verify <dir> [--json] [--allow-noncanonical] | verify-triad <triad.json> [--json] [--allow-noncanonical] | verify-placement <placement.json> [--json] [--allow-noncanonical] | inspect-batch [--allow-noncanonical]>",
            file=sys.stderr,
        )
        return 2
    mode = sys.argv[1]
    strict = "--allow-noncanonical" not in sys.argv
    if mode == "verify":
        if len(sys.argv) < 3:
            return 2
        as_json = "--json" in sys.argv[3:]
        return cmd_verify(_validate_cli_path(sys.argv[2]), as_json=as_json, strict=strict)
    if mode == "verify-triad":
        if len(sys.argv) < 3:
            return 2
        as_json = "--json" in sys.argv[3:]
        return cmd_verify_triad(_validate_cli_path(sys.argv[2]), as_json=as_json, strict=strict)
    if mode == "verify-placement":
        if len(sys.argv) < 3:
            return 2
        as_json = "--json" in sys.argv[3:]
        return cmd_verify_placement(_validate_cli_path(sys.argv[2]), as_json=as_json, strict=strict)
    if mode == "inspect-batch":
        return cmd_inspect_batch(strict=strict)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        if "--json" in sys.argv:
            print(json.dumps({"ok": False, "failed": 1, "error": f"{type(exc).__name__}: {exc}"}))
        else:
            print(f"FAIL unhandled: {type(exc).__name__}: {exc}")
        sys.exit(1)
