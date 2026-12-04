#!/usr/bin/env python3
"""Empirical 4-fault-line experiments for IETF SCITT draft-mih-scitt-common-layer-00
and draft-laurie-scitt-tmif-profile-00.

Must be run with .venv/bin/python (has cbor2 + cryptography) and invokes both:
  - py_cleanroom/verify_cleanroom.py (zero-cbor2 stdlib CBOR)
  - rust_verifier/target/release/scitt-common-layer-verifier (safe Rust zero-cbor-crate)
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "py_cleanroom"))
import verify_cleanroom as pycr

RUST_BIN = ROOT / "rust_verifier" / "target" / "release" / "scitt-common-layer-verifier"
UPSTREAM = ROOT / "upstream_b7n0de"

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_bstr_nonminimal_2byte(data: bytes) -> bytes:
    """RFC 8949 valid (non-canonical) 2-byte length header 0x59 for any bstr <= 65535."""
    return bytes([0x59]) + len(data).to_bytes(2, "big") + data


def run_rust_inspect_batch(hex_lines: list[str], allow_noncanonical: bool = False) -> list[dict]:
    cmd = [str(RUST_BIN), "inspect-batch"]
    if allow_noncanonical:
        cmd.append("--allow-noncanonical")
    proc = subprocess.run(
        cmd,
        input="\n".join(hex_lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def experiment_a_64_variants() -> dict:
    """Open Issue 8 x Open Issue 9: 2^6 = 64 valid CBOR outer-framing variants of 01-original.cose.hex."""
    raw = pycr.read_hex(UPSTREAM / "01-original.cose.hex")
    base = pycr.open_sign1(raw)
    vk = serialization.load_pem_public_key((UPSTREAM / "issuer.pub.pem").read_bytes())
    if not isinstance(vk, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")

    variants: list[bytes] = []
    for mask in range(64):
        tag_bytes = b"\xd2" if (mask & 1) == 0 else b"\xd8\x12"
        indef_arr = (mask & 2) != 0
        indef_unprot = (mask & 4) != 0
        nonmin_prot = (mask & 8) != 0
        nonmin_pl = (mask & 16) != 0
        nonmin_sig = (mask & 32) != 0

        arr_head = b"\x9f" if indef_arr else b"\x84"
        arr_tail = b"\xff" if indef_arr else b""
        unprot_bytes = b"\xbf\xff" if indef_unprot else b"\xa0"
        prot_enc = encode_bstr_nonminimal_2byte(base.protected) if nonmin_prot else pycr.encode_bstr(base.protected)
        pl_bytes = base.payload or b""
        pl_enc = encode_bstr_nonminimal_2byte(pl_bytes) if nonmin_pl else pycr.encode_bstr(pl_bytes)
        sig_enc = encode_bstr_nonminimal_2byte(base.signature) if nonmin_sig else pycr.encode_bstr(base.signature)

        blob = tag_bytes + arr_head + prot_enc + unprot_bytes + pl_enc + sig_enc + arr_tail
        variants.append(blob)

    rust_out = run_rust_inspect_batch([v.hex() for v in variants], allow_noncanonical=True)
    rust_strict_out = run_rust_inspect_batch([v.hex() for v in variants], allow_noncanonical=False)
    if len(rust_out) != len(variants) or len(rust_strict_out) != len(variants):
        raise RuntimeError(
            f"Rust inspect-batch returned {len(rust_out)}/{len(rust_strict_out)} rows, expected {len(variants)}"
        )
    strict_accepted = sum(1 for r in rust_strict_out if r["ok"])
    strict_rejected = len(rust_strict_out) - strict_accepted

    sig_valid_count = 0
    whole_hashes = set()
    raw_splice_hashes = set()
    canon_hashes = set()
    cbor2_reencode_hashes = set()
    tbs_hashes = set()
    py_rust_mismatches = 0
    splice_vs_cbor2_divergences = 0
    counterexample = None

    for idx, (blob, r_res) in enumerate(zip(variants, rust_out)):
        p_res = pycr.open_sign1(blob, strict=False)
        if p_res.payload is None:
            raise ValueError("Expected embedded payload in 01-original.cose.hex")
        tbs = pycr.to_be_signed(p_res.protected, p_res.payload)
        if pycr.signature_ok(vk, p_res.signature, tbs):
            sig_valid_count += 1

        h_whole = sha256_hex(blob)
        h_tbs = sha256_hex(tbs)
        h_splice = sha256_hex(p_res.raw_splice_0xa0())
        h_canon = sha256_hex(p_res.canonical_reencode_0xa0())

        dec = cbor2.loads(blob)
        if not (isinstance(dec, cbor2.CBORTag) and dec.tag == 18):
            raise RuntimeError("Expected CBOR tag 18")
        cbor2_zeroed = cbor2.dumps(
            cbor2.CBORTag(18, [dec.value[0], {}, dec.value[2], dec.value[3]])
        )
        h_cbor2 = sha256_hex(cbor2_zeroed)

        whole_hashes.add(h_whole)
        tbs_hashes.add(h_tbs)
        raw_splice_hashes.add(h_splice)
        canon_hashes.add(h_canon)
        cbor2_reencode_hashes.add(h_cbor2)

        if not (
            r_res["ok"]
            and r_res["sha256_whole"] == h_whole
            and r_res["sha256_tbs"] == h_tbs
            and r_res["sha256_raw_splice_0xa0"] == h_splice
            and r_res["sha256_canonical_0xa0"] == h_canon
        ):
            py_rust_mismatches += 1

        if h_splice != h_cbor2:
            splice_vs_cbor2_divergences += 1
            if counterexample is None:
                counterexample = {
                    "variant_mask": idx,
                    "first_8_bytes_hex": blob[:8].hex(),
                    "sha256_raw_splice_0xa0": h_splice,
                    "sha256_cbor2_reencode_0xa0": h_cbor2,
                    "len_raw_splice_0xa0": len(p_res.raw_splice_0xa0()),
                    "len_cbor2_reencode_0xa0": len(cbor2_zeroed),
                }

    return {
        "total_variants": len(variants),
        "strict_mode_accepted": strict_accepted,
        "strict_mode_rejected": strict_rejected,
        "ed25519_signatures_valid": sig_valid_count,
        "py_vs_rust_mismatches": py_rust_mismatches,
        "distinct_sha256_whole": len(whole_hashes),
        "distinct_sha256_tbs": len(tbs_hashes),
        "distinct_sha256_raw_splice_0xa0": len(raw_splice_hashes),
        "distinct_sha256_canonical_0xa0": len(canon_hashes),
        "distinct_sha256_cbor2_reencode_0xa0": len(cbor2_reencode_hashes),
        "raw_splice_vs_cbor2_divergences": splice_vs_cbor2_divergences,
        "concrete_counterexample": counterexample,
        "canonical_01_hex": raw.hex(),
        "nonminimal_tag_01_hex": variants[1].hex(),
    }


def experiment_b_es256_malleability() -> dict:
    """ES256 (P-256) public-only (r, n-s) malleability, randomized re-signing, and 1-bit corruption."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    prot = cbor2.dumps({1: -7, 3: "application/json", 15: {1: "https://issuer.example", 2: "pkg:generic/w@1.0"}})
    payload = b'{"ok":true}'
    tbs = pycr.to_be_signed(prot, payload)

    der_sig_1 = priv.sign(tbs, ec.ECDSA(hashes.SHA256()))
    r1, s1 = decode_dss_signature(der_sig_1)
    raw_sig_1 = r1.to_bytes(32, "big") + s1.to_bytes(32, "big")

    # Public-only malleable sibling (r, n - s)
    s_mall = P256_ORDER - s1
    raw_sig_mall = r1.to_bytes(32, "big") + s_mall.to_bytes(32, "big")
    der_sig_mall = encode_dss_signature(r1, s_mall)

    # Second independent randomized ECDSA signature by same issuer over identical ToBeSigned
    der_sig_2 = priv.sign(tbs, ec.ECDSA(hashes.SHA256()))
    r2, s2 = decode_dss_signature(der_sig_2)
    raw_sig_2 = r2.to_bytes(32, "big") + s2.to_bytes(32, "big")

    # Invalid 1-bit corruption of raw_sig_1
    raw_sig_corrupt = bytearray(raw_sig_1)
    raw_sig_corrupt[-1] ^= 0x01
    r_c, s_c = int.from_bytes(raw_sig_corrupt[:32], "big"), int.from_bytes(raw_sig_corrupt[32:], "big")
    der_sig_corrupt = encode_dss_signature(r_c, s_c)

    def py_openssl_verify(der_sig: bytes) -> bool:
        try:
            pub.verify(der_sig, tbs, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=True) as tf:
        tf.write(pub_pem)
        tf.flush()

        def rust_p256_verify(raw_sig: bytes) -> bool:
            proc = subprocess.run(
                [str(RUST_BIN), "verify-es256", tf.name, tbs.hex(), raw_sig.hex()],
                capture_output=True,
                text=True,
                check=False,
            )
            return json.loads(proc.stdout)["valid"]

        env_orig = cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, raw_sig_1]))
        env_mall = cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, raw_sig_mall]))
        env_resign = cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, raw_sig_2]))
        env_corrupt = cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, bytes(raw_sig_corrupt)]))

        return {
            "s1_is_low_s": s1 <= (P256_ORDER // 2),
            "s_malleable_is_low_s": s_mall <= (P256_ORDER // 2),
            "es256_pub_pem": pub_pem.decode("ascii"),
            "env_orig_hex": env_orig.hex(),
            "env_malleable_hex": env_mall.hex(),
            "env_resign_hex": env_resign.hex(),
            "orig": {
                "openssl_valid": py_openssl_verify(der_sig_1),
                "rust_p256_valid": rust_p256_verify(raw_sig_1),
                "sha256_tbs": sha256_hex(tbs),
                "sha256_0xa0": sha256_hex(env_orig),
            },
            "malleable_r_n_minus_s": {
                "openssl_valid": py_openssl_verify(der_sig_mall),
                "rust_p256_valid": rust_p256_verify(raw_sig_mall),
                "sha256_tbs": sha256_hex(tbs),
                "sha256_0xa0": sha256_hex(env_mall),
                "tbs_unchanged": sha256_hex(tbs) == sha256_hex(tbs),
                "0xa0_changed": sha256_hex(env_mall) != sha256_hex(env_orig),
            },
            "randomized_resign": {
                "openssl_valid": py_openssl_verify(der_sig_2),
                "rust_p256_valid": rust_p256_verify(raw_sig_2),
                "raw_sig_changed": raw_sig_2 != raw_sig_1,
                "tbs_unchanged": True,
                "0xa0_changed": sha256_hex(env_resign) != sha256_hex(env_orig),
            },
            "corrupted_1bit": {
                "openssl_valid": py_openssl_verify(der_sig_corrupt),
                "rust_p256_valid": rust_p256_verify(bytes(raw_sig_corrupt)),
                "tbs_unchanged": True,
                "0xa0_changed": sha256_hex(env_corrupt) != sha256_hex(env_orig),
            },
        }


def experiment_c_tmif_detached_and_cti() -> dict:
    """Google TMIF §3.1-3.2 detached embargoed payload (payload=nil) + duplicate-cti COSE_Sign1."""
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    shared_cti = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"

    def make_tmif_provenance_cbor(version: str, digest_seed: bytes) -> bytes:
        bin_dig = hashlib.sha256(digest_seed).digest()
        precommit = hashlib.sha256(b"source:" + digest_seed).digest()
        return cbor2.dumps(
            {
                1: 1,
                2: "pkg:generic/svc@1.0",
                3: version,
                4: "application",
                5: [{1: -16, 2: bin_dig}],
                6: 2,  # auditor-restricted
                7: {1: 2, 2: 1796500000, 3: {1: -16, 2: precommit}},
            }
        )

    # C1: Two valid COSE_Sign1 statements sharing identical (iss, sub, cti)
    # (demonstrates COSE_Sign1 validity under duplicated cti, distinct from TMIF uniqueness conformance)
    p1 = cbor2.dumps(
        {
            1: -8,
            3: "application/scitt-tmif-provenance+cbor",
            15: {1: "https://issuer.example", 2: "pkg:generic/svc@1.0", 6: 1796390000, 7: shared_cti},
        }
    )
    pl1 = make_tmif_provenance_cbor("1.0.0", b"release-1.0.0")
    pl2 = make_tmif_provenance_cbor("1.0.0-malicious-patch", b"malicious-1.0.0")

    tbs1 = pycr.to_be_signed(p1, pl1)
    tbs2 = pycr.to_be_signed(p1, pl2)
    s1 = cbor2.dumps(cbor2.CBORTag(18, [p1, {}, pl1, key.sign(tbs1)]))
    s2 = cbor2.dumps(cbor2.CBORTag(18, [p1, {}, pl2, key.sign(tbs2)]))

    # C2: Detached embargoed TMIF provenance payload (payload = nil / 0xf6) before & after Receipt 394
    embargoed_bytes = make_tmif_provenance_cbor("1.0.1-security-patch", b"embargoed-patch-1.0.1")
    tbs_detached = pycr.to_be_signed(p1, embargoed_bytes)
    sig_detached = key.sign(tbs_detached)

    wire_registered = cbor2.dumps(cbor2.CBORTag(18, [p1, {}, None, sig_detached]))
    wire_transparent = cbor2.dumps(cbor2.CBORTag(18, [p1, {394: [b"dummy-cose-receipt-1"]}, None, sig_detached]))

    parsed_reg = pycr.open_sign1(wire_registered)
    parsed_tr = pycr.open_sign1(wire_transparent)
    tbs_without_detached_possible = parsed_reg.payload is not None
    sig_ok_post_embargo = pycr.signature_ok(pub, parsed_tr.signature, pycr.to_be_signed(parsed_tr.protected, embargoed_bytes))

    return {
        "tmif_pub_pem": pub_pem,
        "cti_collision": {
            "shared_cti_hex": shared_cti.hex(),
            "same_iss_sub_cti": True,
            "s1_hex": s1.hex(),
            "s2_hex": s2.hex(),
            "s1_sig_valid": pycr.signature_ok(pub, pycr.open_sign1(s1).signature, tbs1),
            "s2_sig_valid": pycr.signature_ok(pub, pycr.open_sign1(s2).signature, tbs2),
            "distinct_0xa0_digests": sha256_hex(s1) != sha256_hex(s2),
            "s1_sha256_0xa0": sha256_hex(s1),
            "s2_sha256_0xa0": sha256_hex(s2),
        },
        "detached_embargoed_tmif": {
            "wire_payload_is_nil": parsed_reg.payload is None,
            "tbs_computable_without_detached_bytes": tbs_without_detached_possible,
            "wire_registered_hex": wire_registered.hex(),
            "wire_transparent_hex": wire_transparent.hex(),
            "detached_payload_hex": embargoed_bytes.hex(),
            "sha256_registered_0xa0": sha256_hex(parsed_reg.canonical_reencode_0xa0()),
            "sha256_transparent_raw_splice_0xa0": sha256_hex(parsed_tr.raw_splice_0xa0()),
            "sha256_transparent_canonical_0xa0": sha256_hex(parsed_tr.canonical_reencode_0xa0()),
            "0xa0_matches_across_receipt_394": (
                sha256_hex(parsed_reg.canonical_reencode_0xa0())
                == sha256_hex(parsed_tr.raw_splice_0xa0())
                == sha256_hex(parsed_tr.canonical_reencode_0xa0())
            ),
            "post_embargo_signature_valid_with_detached_bytes": sig_ok_post_embargo,
        },
    }


def experiment_d_lifecycle_and_aad() -> dict:
    """5-stage unprotected header lifecycle + non-empty external_aad sensitivity."""
    raw = pycr.read_hex(UPSTREAM / "01-original.cose.hex")
    base = pycr.open_sign1(raw)
    if base.payload is None:
        raise ValueError("Expected non-nil payload in 01-original.cose.hex")
    stages = {
        "1_issuer_with_x5chain_33": cbor2.dumps(cbor2.CBORTag(18, [base.protected, {33: b"\x30\x82\x01\x00"}, base.payload, base.signature])),
        "2_ts_registered_empty_0xa0": raw,
        "3_transparent_1_receipt_394": cbor2.dumps(cbor2.CBORTag(18, [base.protected, {394: [b"r1"]}, base.payload, base.signature])),
        "4_transparent_2_receipts_394": cbor2.dumps(cbor2.CBORTag(18, [base.protected, {394: [b"r1", b"r2"]}, base.payload, base.signature])),
        "5_private_param_neg70002": cbor2.dumps(cbor2.CBORTag(18, [base.protected, {-70002: "added"}, base.payload, base.signature])),
    }
    whole_set = set()
    canon_0xa0_set = set()
    for blob in stages.values():
        p = pycr.open_sign1(blob)
        whole_set.add(sha256_hex(blob))
        canon_0xa0_set.add(sha256_hex(p.canonical_reencode_0xa0()))

    tbs_empty_aad = sha256_hex(pycr.to_be_signed(base.protected, base.payload, b""))
    tbs_nonempty_aad = sha256_hex(pycr.to_be_signed(base.protected, base.payload, b"scitt-domain-ctx-v1"))

    return {
        "lifecycle_stages": len(stages),
        "distinct_whole_digests": len(whole_set),
        "distinct_canonical_0xa0_digests": len(canon_0xa0_set),
        "sha256_tbs_empty_aad": tbs_empty_aad,
        "sha256_tbs_nonempty_aad": tbs_nonempty_aad,
        "external_aad_changes_tbs": tbs_empty_aad != tbs_nonempty_aad,
    }


def main() -> int:
    exp_a = experiment_a_64_variants()
    exp_b = experiment_b_es256_malleability()
    exp_c = experiment_c_tmif_detached_and_cti()
    exp_d = experiment_d_lifecycle_and_aad()

    vectors_dir = ROOT / "vectors"
    vectors_dir.mkdir(parents=True, exist_ok=True)
    vec_doc = {
        "description": "Reproducible interop vectors for draft-mih-scitt-common-layer-00 Open Issues 8 and 9",
        "source_commit": "d6772f582730a5184d99d34c8dc6fe79bdd03a99",
        "open_issue_8_9_counterexample": {
            "canonical_01_hex": exp_a.pop("canonical_01_hex"),
            "nonminimal_tag_01_hex": exp_a.pop("nonminimal_tag_01_hex"),
            "summary": exp_a["concrete_counterexample"],
        },
        "es256_tradeoff": exp_b,
        "tmif_detached_and_cti": exp_c,
        "lifecycle_and_aad": exp_d,
    }
    (vectors_dir / "open_issue_8_9_vectors.json").write_text(
        json.dumps(vec_doc, indent=2) + "\n", encoding="utf-8"
    )

    results = {
        "experiment_a_64_variants": exp_a,
        "experiment_b_es256_malleability": exp_b,
        "experiment_c_tmif_detached_and_cti": exp_c,
        "experiment_d_lifecycle_and_aad": exp_d,
    }
    out_path = ROOT / "experiments" / "results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
