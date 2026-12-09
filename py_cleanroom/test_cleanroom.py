#!/usr/bin/env python3
"""Unit tests for all RFC 8949 §4.2 traps and CodeRabbit CLI fixes in py_cleanroom."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_cleanroom as vc


def expect_malformed(raw: bytes, label: str, strict: bool = True) -> None:
    try:
        vc.parse_cbor_exact(raw, strict=strict)
    except vc.Malformed:
        return
    raise AssertionError(f"Expected Malformed for {label} (strict={strict})")


def main() -> int:
    # 1. Recursion depth cap (> 16, including 10,000-byte nesting)
    expect_malformed((b"\x81" * 20) + b"\x00", "depth 20")
    expect_malformed((b"\x81" * 10_000) + b"\x00", "depth 10000")

    # 2. Duplicate map keys & out-of-order map keys in strict mode
    expect_malformed(b"\xa2\x01\x61a\x01\x61b", "duplicate raw key 1")
    expect_malformed(b"\xa2\x01\x61a\xf9\x3c\x00\x61b", "duplicate 1 vs 1.0")
    expect_malformed(b"\xa2\x01\x61a\xf5\x61b", "duplicate 1 vs true")
    expect_malformed(b"\xa2\xf9\x00\x00\x61a\xf9\x80\x00\x61b", "duplicate 0.0 vs -0.0")
    expect_malformed(b"\xa1\xa0\x01", "unhashable map key {}")
    # Out-of-order keys: {34: 1, 33: 2} -> 0xa2 0x18 0x22 0x01 0x18 0x21 0x02
    expect_malformed(b"\xa2\x18\x22\x01\x18\x21\x02", "out-of-order map keys in strict mode", strict=True)
    vc.parse_cbor_exact(b"\xa2\x18\x22\x01\x18\x21\x02", strict=False)

    # 3. Trailing bytes
    expect_malformed(b"\x01\x00", "trailing byte")

    # 4. Non-minimal ints/tags + non-shortest floats in strict mode
    expect_malformed(b"\x18\x05", "non-minimal uint 0x18 0x05", strict=True)
    expect_malformed(b"\xd8\x12\x00", "non-minimal tag 18", strict=True)
    expect_malformed(b"\xf8\x14", "two-byte simple < 32", strict=True)
    expect_malformed(b"\xf8\x14", "two-byte simple < 32 (non-strict)", strict=False)
    # binary32 1.5 (0xfa 0x3f 0xc0 0x00 0x00) fits exactly in binary16
    expect_malformed(b"\xfa\x3f\xc0\x00\x00", "non-shortest binary32 1.5 in strict mode", strict=True)
    vc.parse_cbor_exact(b"\xfa\x3f\xc0\x00\x00", strict=False)

    # 5. Indefinite-length rejected in strict mode, allowed in non-strict
    expect_malformed(b"\x9f\x01\xff", "indefinite array in strict mode", strict=True)
    vc.parse_cbor_exact(b"\x9f\x01\xff", strict=False)

    # 6. Strict UTF-8 validation in tstr
    expect_malformed(b"\x62\xc0\xaf", "overlong UTF-8 0xc0 0xaf")
    expect_malformed(b"\x63\xed\xa0\x80", "UTF-16 surrogate 0xed 0xa0 0x80")
    expect_malformed(b"\x61\x80", "lone UTF-8 continuation 0x80")

    # 7. Empty protected-header byte string (RFC 9052 §3): 18([h'', {}, h'', h''])
    s_empty = vc.open_sign1(bytes.fromhex("d28440a04040"), strict=True)
    if s_empty.protected != b"" or s_empty.protected_map != {}:
        raise AssertionError("Expected empty protected_map for h''")

    # 8. Detached payload (nil) must NOT yield sha256_tbs in inspect-batch
    s_nil = vc.open_sign1(bytes.fromhex("d28443a10127a0f640"), strict=True)
    if s_nil.payload is not None:
        raise AssertionError("Expected None payload for nil")
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent / "verify_cleanroom.py"), "inspect-batch"],
        input="d28443a10127a0f640\n",
        text=True,
        capture_output=True,
        check=True,
    )
    row = json.loads(proc.stdout.strip())
    if not row["ok"] or row["sha256_tbs"] is not None:
        raise AssertionError(f"Expected sha256_tbs=None for detached nil payload, got {row}")

    # 9. Open Issue 9 triad strict verification + negative tamper test
    triad_path = Path(__file__).resolve().parent.parent / "vectors" / "open_issue_9_cti_collision" / "cti_collision_triad.json"
    if vc.cmd_verify_triad(triad_path, as_json=False, strict=True) != 0:
        raise AssertionError("Expected verify-triad to pass on cti_collision_triad.json")
    triad_doc = json.loads(triad_path.read_text(encoding="utf-8"))
    if triad_doc["s3_references"]["x_supersedes_tbs_sha256_hex"] != "1d3d390f9a53198c9dd04618671f56a8409d390ede26dd9e020692b8e8accb6a":
        raise AssertionError("Expected s1 ToBeSigned digest to match b39f802")
    s1_bytes = bytearray.fromhex(triad_doc["statements_hex"]["s1"])
    s1_bytes[-1] ^= 0x01
    triad_doc["statements_hex"]["s1"] = s1_bytes.hex()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(triad_doc, tf)
        tmp_path = Path(tf.name)
    try:
        if vc.cmd_verify_triad(tmp_path, as_json=False, strict=True) == 0:
            raise AssertionError("Expected verify-triad to reject tampered s1 signature")
    finally:
        tmp_path.unlink(missing_ok=True)

    # 10. Negative regressions for CodeRabbit Major/Minor hardening
    def _expect_triad_fails(payload_obj: object, label: str) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf2:
            json.dump(payload_obj, tf2)
            p2 = Path(tf2.name)
        try:
            if vc.cmd_verify_triad(p2, as_json=False, strict=True) == 0:
                raise AssertionError(f"Expected verify-triad to reject {label}")
        finally:
            p2.unlink(missing_ok=True)

    base_triad = json.loads(triad_path.read_text(encoding="utf-8"))
    # Non-object JSON root [] must fail (not vacuous ok=true!)
    _expect_triad_fails([], "non-object JSON root []")
    # Missing file must return rc=1 cleanly instead of raising OSError
    if vc.cmd_verify_triad(Path("/nonexistent/triad_missing.json"), as_json=False, strict=True) == 0:
        raise AssertionError("Expected verify-triad to return failure on missing file")
    # Empty pools {} must fail (no skipped pool checks)
    d_pools = json.loads(json.dumps(base_triad))
    d_pools["pools"] = {}
    _expect_triad_fails(d_pools, "empty pools {}")
    # Omitted B_after_receipt pool must fail
    d_b = json.loads(json.dumps(base_triad))
    del d_b["pools"]["B_after_receipt"]
    _expect_triad_fails(d_b, "omitted B_after_receipt pool")
    # Null test_only_key / statements_hex must fail cleanly without TypeError
    d_null = json.loads(json.dumps(base_triad))
    d_null["test_only_key"] = None
    _expect_triad_fails(d_null, "null test_only_key")
    # s3_cti_hex colliding with shared_cti_hex must fail
    d_same_cti = json.loads(json.dumps(base_triad))
    d_same_cti["s3_cti_hex"] = d_same_cti["shared_cti_hex"]
    _expect_triad_fails(d_same_cti, "s3_cti_hex == shared_cti_hex")

    # 11. Section 6 carrier-placement pair strict verification + negative regressions
    placement_path = (
        Path(__file__).resolve().parent.parent
        / "vectors"
        / "section_6_carrier_placement"
        / "carrier_placement_pair.json"
    )
    if vc.cmd_verify_placement(placement_path, as_json=False, strict=True) != 0:
        raise AssertionError("Expected verify-placement to pass on carrier_placement_pair.json")

    def _expect_placement_fails(payload_obj: object, label: str) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf3:
            json.dump(payload_obj, tf3)
            p3 = Path(tf3.name)
        try:
            if vc.cmd_verify_placement(p3, as_json=False, strict=True) == 0:
                raise AssertionError(f"Expected verify-placement to reject {label}")
        finally:
            p3.unlink(missing_ok=True)

    base_pl = json.loads(placement_path.read_text(encoding="utf-8"))
    _expect_placement_fails([], "non-object JSON root []")
    if vc.cmd_verify_placement(Path("/nonexistent/placement_missing.json"), as_json=False, strict=True) == 0:
        raise AssertionError("Expected verify-placement to fail cleanly on missing file")
    # Tampered Case A signature must fail
    d_sig = json.loads(json.dumps(base_pl))
    a_bytes = bytearray.fromhex(d_sig["cases"][0]["statement_hex"])
    a_bytes[-1] ^= 0x01
    d_sig["cases"][0]["statement_hex"] = a_bytes.hex()
    _expect_placement_fails(d_sig, "tampered Case A signature")
    # Non-private-use header label (-100) must fail
    d_lbl = json.loads(json.dumps(base_pl))
    d_lbl["profile_for_these_cases"]["citation_header_label"] = -100
    _expect_placement_fails(d_lbl, "non-private-use citation_header_label (-100)")
    # Falsified Case B expected field (claiming AUTHENTICATED without detached bytes) must fail
    d_exp = json.loads(json.dumps(base_pl))
    d_exp["cases"][1]["expected"]["protected_header_citation"] = "AUTHENTICATED"
    _expect_placement_fails(d_exp, "falsified Case B expected protected_header_citation")
    # Lone UTF-16 surrogate in cited_artifact_utf8 must record failure cleanly (no unhandled UnicodeEncodeError)
    d_sur = json.loads(json.dumps(base_pl))
    d_sur["cited_artifact_utf8"] = "\ud800"
    _expect_placement_fails(d_sur, "lone surrogate in cited_artifact_utf8")

    # 12. Section 6 remaining six cases strict verification + damaged-vector refusal tests
    remaining_path = (
        Path(__file__).resolve().parent.parent
        / "vectors"
        / "section_6_carrier_placement"
        / "carrier_placement_remaining.json"
    )
    if vc.cmd_verify_placement(remaining_path, as_json=False, strict=True) != 0:
        raise AssertionError("Expected verify-placement to pass on carrier_placement_remaining.json")

    base_rem = json.loads(remaining_path.read_text(encoding="utf-8"))
    art_dig = bytes.fromhex(base_rem["cited_artifact_sha256_hex"])

    # C1 tampered signature rejected
    r_c1_sig = json.loads(json.dumps(base_rem))
    c1_b = bytearray.fromhex(r_c1_sig["cases"][0]["statement_hex"])
    c1_b[-1] ^= 0x01
    r_c1_sig["cases"][0]["statement_hex"] = c1_b.hex()
    _expect_placement_fails(r_c1_sig, "remaining C1 tampered signature")

    # C1 tampered hash_envelope_preimage_hex rejected
    r_c1_pre = json.loads(json.dumps(base_rem))
    bad_pre = b"tampered preimage bytes"
    r_c1_pre["generator_disclosure"]["hash_envelope_preimage_hex"] = bad_pre.hex()
    r_c1_pre["generator_disclosure"]["hash_envelope_preimage_sha256_hex"] = vc.sha256_hex(bad_pre)
    _expect_placement_fails(r_c1_pre, "remaining C1 mismatched hash envelope preimage")

    # C1 misclassified given.payload_state rejected
    r_c1_st = json.loads(json.dumps(base_rem))
    r_c1_st["cases"][0]["given"]["payload_state"] = "attached_opaque"
    _expect_placement_fails(r_c1_st, "remaining C1 misclassified payload_state")

    # C2 falsified expected match (MATCHES instead of DOES_NOT_MATCH) rejected
    r_c2_exp = json.loads(json.dumps(base_rem))
    r_c2_exp["cases"][1]["expected"]["authenticated_selected_citation_match"] = "MATCHES"
    _expect_placement_fails(r_c2_exp, "remaining C2 falsified expected match")

    # C3 tampered detached payload disclosure (valid sha256 updated, wrong signed bytes) rejected
    r_c3_det = json.loads(json.dumps(base_rem))
    bad_det = b"\xa1\x01\x02"
    r_c3_det["generator_disclosure"]["detached_payload_hex"] = bad_det.hex()
    r_c3_det["generator_disclosure"]["detached_payload_sha256_hex"] = vc.sha256_hex(bad_det)
    _expect_placement_fails(r_c3_det, "remaining C3 wrong disclosed detached bytes")

    # C4 falsified carriage (INDETERMINATE instead of NONCONFORMING_MISSING_REQUIRED_CITATION) rejected
    r_c4_exp = json.loads(json.dumps(base_rem))
    r_c4_exp["cases"][3]["expected"]["whole_statement_carriage"] = "INDETERMINATE"
    _expect_placement_fails(r_c4_exp, "remaining C4 falsified whole_statement_carriage")

    # C5 falsified expected match (attempting to authenticate unprotected citation) rejected
    r_c5_exp = json.loads(json.dumps(base_rem))
    r_c5_exp["cases"][4]["expected"]["authenticated_selected_citation_match"] = "MATCHES"
    _expect_placement_fails(r_c5_exp, "remaining C5 falsified authenticated match on unprotected citation")

    # C5 tampered unprotected citation digest (Ed25519 still verifies, digest check catches it)
    r_c5_unprot = json.loads(json.dumps(base_rem))
    c5_b = bytearray.fromhex(r_c5_unprot["cases"][4]["statement_hex"])
    pos5 = c5_b.index(art_dig)
    c5_b[pos5] ^= 0x01
    r_c5_unprot["cases"][4]["statement_hex"] = c5_b.hex()
    _expect_placement_fails(r_c5_unprot, "remaining C5 tampered unprotected citation digest")

    # C6 tampered protected citation digest (1-bit flip breaks Ed25519)
    r_c6_prot = json.loads(json.dumps(base_rem))
    c6_b = bytearray.fromhex(r_c6_prot["cases"][5]["statement_hex"])
    pos6 = c6_b.index(art_dig)
    c6_b[pos6] ^= 0x01
    r_c6_prot["cases"][5]["statement_hex"] = c6_b.hex()
    _expect_placement_fails(r_c6_prot, "remaining C6 tampered protected citation digest")

    # C6 falsified carriage (INDETERMINATE instead of CONFORMING) rejected
    r_c6_exp = json.loads(json.dumps(base_rem))
    r_c6_exp["cases"][5]["expected"]["whole_statement_carriage"] = "INDETERMINATE"
    _expect_placement_fails(r_c6_exp, "remaining C6 falsified CONFORMING carriage")

    # Remaining structural & profile damage checks
    r_lbl = json.loads(json.dumps(base_rem))
    r_lbl["profile_for_these_cases"]["citation_header_label"] = -100
    _expect_placement_fails(r_lbl, "remaining non-private-use header label (-100)")

    r_other = json.loads(json.dumps(base_rem))
    r_other["other_artifact_utf8"] = base_rem["cited_artifact_utf8"]
    r_other["other_artifact_sha256_hex"] = base_rem["cited_artifact_sha256_hex"]
    _expect_placement_fails(r_other, "remaining colliding other_artifact == cited_artifact")

    r_missing = json.loads(json.dumps(base_rem))
    r_missing["cases"].pop()
    _expect_placement_fails(r_missing, "remaining missing 6th case")

    r_trunc = json.loads(json.dumps(base_rem))
    r_trunc["cases"][3]["statement_hex"] = "d28443"
    _expect_placement_fails(r_trunc, "remaining truncated CBOR in C4")

    r_sur_other = json.loads(json.dumps(base_rem))
    r_sur_other["other_artifact_utf8"] = "\ud800"
    _expect_placement_fails(r_sur_other, "remaining lone surrogate in other_artifact_utf8")

    # 13. Independent damaged-vector refusal check against standalone check_remaining.py
    check_rem_script = (
        Path(__file__).resolve().parent.parent
        / "vectors"
        / "section_6_carrier_placement"
        / "check_remaining.py"
    )
    proc_valid = subprocess.run(
        [sys.executable, "-I", str(check_rem_script), str(remaining_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc_valid.returncode != 0 or "96 of 96 checks pass" not in proc_valid.stdout or proc_valid.stderr:
        raise AssertionError(
            f"Expected check_remaining.py baseline pass, got rc={proc_valid.returncode}, stderr={proc_valid.stderr!r}"
        )
    for label, damaged_obj in (
        ("C1 tampered signature", r_c1_sig),
        ("C4 truncated CBOR", r_trunc),
        ("C5 falsified unprotected match", r_c5_exp),
    ):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf4:
            json.dump(damaged_obj, tf4)
            p4 = Path(tf4.name)
        try:
            proc_rem = subprocess.run(
                [sys.executable, "-I", str(check_rem_script), str(p4)],
                text=True,
                capture_output=True,
                check=False,
            )
            if proc_rem.returncode != 1 or "FAIL  " not in proc_rem.stdout or proc_rem.stderr:
                raise AssertionError(
                    f"Expected check_remaining.py clean refusal (rc=1, FAIL diagnostic, empty stderr) "
                    f"for damaged vector {label}, got rc={proc_rem.returncode}, stderr={proc_rem.stderr!r}"
                )
        finally:
            p4.unlink(missing_ok=True)

    # 14. Section 6 exclusive-carriage follow-up (C7, C8, C8a-C8d) + damaged-vector refusal
    excl_path = (
        Path(__file__).resolve().parent.parent
        / "vectors"
        / "section_6_carrier_placement"
        / "carrier_placement_exclusive_followup.json"
    )
    if vc.cmd_verify_placement(excl_path, as_json=False, strict=True) != 0:
        raise AssertionError("Expected strict exclusive_followup placement verification to pass")

    base_excl = json.loads(excl_path.read_text(encoding="utf-8"))

    # C7 tampered signature rejected
    e_c7_sig = json.loads(json.dumps(base_excl))
    raw_c7 = bytearray.fromhex(e_c7_sig["cases"][0]["statement_hex"])
    raw_c7[-1] ^= 0x01
    e_c7_sig["cases"][0]["statement_hex"] = bytes(raw_c7).hex()
    _expect_placement_fails(e_c7_sig, "exclusive_followup C7 tampered signature")

    # C8 falsified as CONFORMING instead of NONCONFORMING_DUPLICATE_CARRIAGE rejected
    e_c8_conf = json.loads(json.dumps(base_excl))
    e_c8_conf["cases"][1]["expected"]["whole_statement_carriage"] = "CONFORMING"
    _expect_placement_fails(e_c8_conf, "exclusive_followup C8 falsified as CONFORMING")

    # C8b falsified as NONCONFORMING_DUPLICATE_CARRIAGE instead of NONCONFORMING_CONFLICTING_CARRIAGE rejected
    e_c8b_dup = json.loads(json.dumps(base_excl))
    e_c8b_dup["cases"][3]["expected"]["whole_statement_carriage"] = "NONCONFORMING_DUPLICATE_CARRIAGE"
    _expect_placement_fails(e_c8b_dup, "exclusive_followup C8b falsified as NONCONFORMING_DUPLICATE_CARRIAGE")

    # C8c falsified as CONFORMING instead of REJECTED_NONCANONICAL_CBOR rejected
    e_c8c_conf = json.loads(json.dumps(base_excl))
    e_c8c_conf["cases"][4]["expected"]["whole_statement_carriage"] = "CONFORMING"
    _expect_placement_fails(e_c8c_conf, "exclusive_followup C8c falsified as CONFORMING")

    # Missing/false deterministic_cbor_payloads in profile rejected
    e_det = json.loads(json.dumps(base_excl))
    e_det["profile_for_these_cases"]["deterministic_cbor_payloads"] = False
    _expect_placement_fails(e_det, "exclusive_followup deterministic_cbor_payloads=false")

    # Non-private-use header label rejected
    e_lbl = json.loads(json.dumps(base_excl))
    e_lbl["profile_for_these_cases"]["citation_header_label"] = -100
    _expect_placement_fails(e_lbl, "exclusive_followup non-private-use header label (-100)")

    # Standalone check_exclusive_followup.py passes valid and refuses damaged
    check_excl_script = (
        Path(__file__).resolve().parent.parent
        / "vectors"
        / "section_6_carrier_placement"
        / "check_exclusive_followup.py"
    )
    proc_excl_ok = subprocess.run(
        [sys.executable, "-I", str(check_excl_script), str(excl_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc_excl_ok.returncode != 0 or "82 of 82 checks pass" not in proc_excl_ok.stdout or proc_excl_ok.stderr:
        raise AssertionError(
            f"Expected check_exclusive_followup.py baseline pass, got rc={proc_excl_ok.returncode}, stderr={proc_excl_ok.stderr!r}"
        )
    for label, damaged_obj in (
        ("C7 tampered signature", e_c7_sig),
        ("C8 falsified CONFORMING", e_c8_conf),
        ("C8b falsified DUPLICATE", e_c8b_dup),
        ("C8c falsified CONFORMING", e_c8c_conf),
        ("deterministic_cbor_payloads=false", e_det),
    ):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf5:
            json.dump(damaged_obj, tf5)
            p5 = Path(tf5.name)
        try:
            proc_excl_bad = subprocess.run(
                [sys.executable, "-I", str(check_excl_script), str(p5)],
                text=True,
                capture_output=True,
                check=False,
            )
            if proc_excl_bad.returncode != 1 or "FAIL  " not in proc_excl_bad.stdout or proc_excl_bad.stderr:
                raise AssertionError(
                    f"Expected check_exclusive_followup.py clean refusal for {label}, "
                    f"got rc={proc_excl_bad.returncode}, stderr={proc_excl_bad.stderr!r}"
                )
        finally:
            p5.unlink(missing_ok=True)

    print("ALL 64 PY_CLEANROOM RFC 8949 §4.2, TRIAD & SECTION 6 PLACEMENT TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
