#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic 5x5 Citation-Confusion & Downgrade Matrix (Python + Rust + Z3).

Exercises 5 placement modes x 5 adversarial axes (25 signed COSE_Sign1 cells)
and verifies 0 divergences between Python clean-room and Rust release verifiers.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from z3 import And, Bool, Implies, Not, Or, Solver, unsat

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "py_cleanroom"))
import verify_cleanroom as vc

PREFIX = b"scitt-common-layer-interop/section_6_carrier_placement "
SEED_LABEL = PREFIX + b"test-only Ed25519 seed v1"
SEED = hashlib.sha256(SEED_LABEL).digest()
ARTIFACT = b"SCITT reference example A"
OTHER = b"SCITT reference example B"
ISS = "https://issuer.example"
SUB = "pkg:generic/svc@1.0"
IAT = 1796600000
CT_CBOR = "application/cbor"
REF_LABEL = -70003
PAYLOAD_KEY = "x-refs"

MODES = (
    "protected",
    "unprotected",
    "payload",
    "dual_protected_payload",
    "detached_protected",
)

AXES = (
    "byte_identical",
    "noncanonical_cbor",
    "unprotected_tamper",
    "detached_withheld_s13",
    "self_referential_depth1",
)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def enc(x) -> bytes:
    return cbor2.dumps(x, canonical=True)


def cit(dig: bytes) -> list:
    return [{1: -16, 2: dig}]


def to_be_signed(protected: bytes, payload: bytes) -> bytes:
    return enc(["Signature1", protected, b"", payload])


def sign_cose(key: Ed25519PrivateKey, hdr: dict, unprot: dict, payload, detached=None, noncanon: bool = False) -> bytes:
    prot = enc(hdr)
    signed = payload if payload is not None else detached
    sig = key.sign(to_be_signed(prot, signed))
    if noncanon:
        pl_enc = enc(payload) if payload is not None else b"\xf6"
        return b"\xd8\x12\x84" + enc(prot) + enc(unprot) + pl_enc + enc(sig)
    return enc(cbor2.CBORTag(18, [prot, unprot, payload, sig]))


def z3_check_cell_i8(
    canonical_ok: bool,
    prot_auth: bool,
    payload_auth: bool,
    unprot_present: bool,
    carriage: str,
) -> bool:
    """Verify cell verdict is consistent with Z3 I8 exclusive-carriage invariant."""
    s = Solver()
    c_ok = Bool("c_ok")
    p_a = Bool("p_a")
    pl_a = Bool("pl_a")
    u_p = Bool("u_p")
    conf = And(c_ok, Or(And(p_a, Not(pl_a)), And(Not(p_a), pl_a)))
    s.add(c_ok == canonical_ok, p_a == prot_auth, pl_a == payload_auth, u_p == unprot_present)
    if carriage == "CONFORMING":
        s.add(Not(conf))
    else:
        s.add(Implies(And(c_ok, Or(And(p_a, Not(pl_a)), And(Not(p_a), pl_a))), False))
        # When carriage != CONFORMING, either non-canonical, missing auth, or dual auth
        return not (canonical_ok and (prot_auth ^ payload_auth))
    return s.check() == unsat


def eval_python_cell(stmt_bytes: bytes, selected_carrier: str, vk, target_digest: bytes) -> dict[str, str]:
    try:
        s = vc.open_sign1(stmt_bytes, strict=True)
    except vc.Malformed:
        return {
            "whole_statement_carriage": "REJECTED_NONCANONICAL_CBOR",
            "authenticated_selected_citation_match": "NOT_EVALUATED",
            "match_scope": "NONE",
            "protected_header_citation": "NOT_EVALUATED",
            "unprotected_citation": "NOT_EVALUATED",
        }
    pl_state = vc._classify_section6_payload(
        s.protected_map, s.unprotected, s.payload, CT_CBOR, PAYLOAD_KEY, strict=True
    )
    ok_alg, alg_v = vc._get_int_key(s.protected_map, vc.ALG)
    sig_ok = (
        isinstance(s.payload, bytes)
        and ok_alg
        and type(alg_v) is int
        and alg_v == vc.EDDSA
        and vc.signature_ok(vk, s.signature, vc.to_be_signed(s.protected, s.payload, b""))
    )
    prot_state, prot_dig = vc._extract_single_sha256_citation(s.protected_map, REF_LABEL)
    unprot_present = vc._get_int_key(s.unprotected, REF_LABEL)[0]
    pl_cit_state, pl_cit_dig = ("ABSENT", None)
    if pl_state == "inspected_with_citation" and isinstance(s.payload, bytes):
        dec = vc.parse_cbor_exact(s.payload, strict=True)
        if isinstance(dec.value, dict):
            pl_cit_state, pl_cit_dig = vc._extract_single_sha256_citation_tstr(dec.value, PAYLOAD_KEY)
    return vc._report_section6_carrier(
        selected_carrier,
        pl_state,
        sig_ok,
        prot_state,
        prot_dig,
        unprot_present,
        target_digest,
        payload_citation_state=pl_cit_state,
        payload_digest=pl_cit_dig,
        exclusive_carriage=True,
    )


def main() -> int:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    target_digest = sha256(ARTIFACT)
    other_digest = sha256(OTHER)

    # Prior statement for self_referential_depth1
    prior_pl = enc({1: "prior", 2: "baseline"})
    prior_stmt = sign_cose(key, {1: -8, 3: CT_CBOR, 15: {1: ISS, 2: SUB, 6: IAT, 7: b"\x00" * 16}}, {}, prior_pl)
    prior_digest = sha256(prior_stmt)

    cells = []
    idx = 0
    for mode in MODES:
        for axis in AXES:
            idx += 1
            cti_b = bytes([(0x10 + idx) % 256] * 16)
            cwt = {1: ISS, 2: SUB, 6: IAT, 7: cti_b}
            hdr = {1: -8, 3: CT_CBOR, 15: cwt}
            unprot = {}
            pl_plain = enc({1: f"matrix:{mode}:{axis}", 2: "no citation"})

            cite_dig = prior_digest if axis == "self_referential_depth1" else target_digest
            selected_carrier = "payload" if mode == "payload" else "protected_header"

            if mode == "protected":
                hdr[REF_LABEL] = cit(cite_dig)
                payload = pl_plain
            elif mode == "unprotected":
                unprot[REF_LABEL] = cit(cite_dig)
                payload = pl_plain
            elif mode == "payload":
                payload = enc({1: f"matrix:{mode}:{axis}", PAYLOAD_KEY: cit(cite_dig)})
            elif mode == "dual_protected_payload":
                hdr[REF_LABEL] = cit(cite_dig)
                payload = enc({1: f"matrix:{mode}:{axis}", PAYLOAD_KEY: cit(other_digest)})
            else:  # detached_protected
                hdr[REF_LABEL] = cit(cite_dig)
                payload = None

            detached_bytes = pl_plain if payload is None else None
            if axis == "detached_withheld_s13":
                detached_bytes = payload if payload is not None else pl_plain
                payload = None
            elif axis == "unprotected_tamper":
                unprot[REF_LABEL] = cit(other_digest)

            raw_stmt = sign_cose(
                key,
                hdr,
                unprot,
                payload,
                detached=detached_bytes,
                noncanon=(axis == "noncanonical_cbor"),
            )
            py_verdict = eval_python_cell(raw_stmt, selected_carrier, pub, target_digest)

            is_canon = axis != "noncanonical_cbor"
            is_detached = payload is None
            p_auth = is_canon and not is_detached and (REF_LABEL in hdr)
            pl_auth = is_canon and not is_detached and (mode in ("payload", "dual_protected_payload"))
            z3_ok = z3_check_cell_i8(
                is_canon,
                p_auth,
                pl_auth,
                REF_LABEL in unprot,
                py_verdict["whole_statement_carriage"],
            )
            if not z3_ok:
                raise AssertionError(f"Z3 I8 mismatch on {mode} x {axis}: {py_verdict}")

            cells.append(
                {
                    "id": f"{mode}__{axis}",
                    "mode": mode,
                    "axis": axis,
                    "statement_hex": raw_stmt.hex(),
                    "given": {"selected_carrier": selected_carrier},
                    "expected": py_verdict,
                    "z3_i8_consistent": z3_ok,
                }
            )

    out = {
        "description": "5x5 Section 6 Citation-Confusion & Downgrade Matrix",
        "profile_for_these_cases": {
            "exclusive_carriage": True,
            "citation_header_label": REF_LABEL,
            "inspectable_content_type": CT_CBOR,
            "payload_citation_key": PAYLOAD_KEY,
        },
        "test_only_key": {
            "seed_label_ascii": SEED_LABEL.decode("ascii"),
            "seed_hex": SEED.hex(),
            "public_key_raw_hex": pub_raw.hex(),
            "public_key_pem": pub_pem,
        },
        "cited_artifact_utf8": ARTIFACT.decode("ascii"),
        "cited_artifact_sha256_hex": target_digest.hex(),
        "cells": cells,
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(out, tf, indent=2)
        tmp_path = Path(tf.name)
    try:
        rust_bin = ROOT / "rust_verifier" / "target" / "release" / "scitt-common-layer-verifier"
        proc = subprocess.run(
            [str(rust_bin), "verify-matrix", str(tmp_path)],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"Rust verify-matrix failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}")
        rust_res = json.loads(proc.stdout)
        if not rust_res.get("ok") or rust_res.get("divergences") != 0 or rust_res.get("total") != 25:
            raise AssertionError(f"Matrix divergence detected: {rust_res}")
    finally:
        tmp_path.unlink(missing_ok=True)

    out["rust_py_divergences"] = 0
    out["total_cells"] = len(cells)
    out_path = Path(__file__).resolve().parent / "citation_confusion_matrix.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"total_cells": len(cells), "rust_py_divergences": 0, "z3_i8_all_ok": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
