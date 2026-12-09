# SPDX-License-Identifier: Apache-2.0
"""Independent check of carrier_placement_exclusive_followup.json.

Standard library only. Imports CBOR/Sig_structure/Ed25519 primitives from
check_placement.py unchanged, plus a compact strict RFC 8949 Section 4.2.1
canonical CBOR validator for non-minimal encoding rejection checks.

Usage: python3 -I check_exclusive_followup.py carrier_placement_exclusive_followup.json
"""
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_placement as cp

check = cp.check
CBOR_ERRORS = (ValueError, IndexError, TypeError, UnicodeDecodeError)

GIVEN = {
    "selected_payload_inspected_and_citation_matches":
        ("payload", "inspected_with_citation"),
    "dual_carrier_same_citation_under_exclusive_carriage":
        ("protected_header", "inspected_with_citation"),
    "selected_payload_match_with_tampered_unprotected_header":
        ("payload", "inspected_with_citation"),
    "dual_carrier_conflicting_citations_under_exclusive_carriage":
        ("protected_header", "inspected_with_citation"),
    "noncanonical_cbor_carrier_rejected_strict":
        ("payload", "noncanonical_cbor_rejected"),
    "section13_protected_ref_visible_payload_withheld":
        ("protected_header", "detached_signing_input_unavailable"),
}


def is_int(x, value):
    return x == value and not isinstance(x, bool)


def _strict_head(b, i):
    if i >= len(b):
        raise ValueError("unexpected end of CBOR")
    ib = b[i]
    mt, ai = ib >> 5, ib & 31
    i += 1
    if ai < 24:
        return mt, ai, i
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    n = sizes.get(ai)
    if n is None:
        raise ValueError("indefinite or reserved CBOR additional info")
    if i + n > len(b):
        raise ValueError("truncated CBOR integer")
    val = int.from_bytes(b[i:i + n], "big")
    if (ai == 24 and val < 24) or (ai == 25 and val < 256) or (
        ai == 26 and val < 65536
    ) or (ai == 27 and val < 4294967296):
        raise ValueError("non-minimal CBOR integer/length")
    return mt, val, i + n


def _strict_item(b, i=0):
    if i >= len(b):
        raise ValueError("unexpected end of CBOR")
    start = i
    if b[i] >> 5 == 7:
        if b[i] == 0xF6:
            return None, i + 1, b[start:i + 1]
        if b[i] in (0xF4, 0xF5):
            return b[i] == 0xF5, i + 1, b[start:i + 1]
        raise ValueError("unsupported simple value or float")
    mt, v, i = _strict_head(b, i)
    if mt == 0:
        return v, i, b[start:i]
    if mt == 1:
        return -1 - v, i, b[start:i]
    if mt == 2:
        if i + v > len(b):
            raise ValueError("truncated bstr")
        return bytes(b[i:i + v]), i + v, b[start:i + v]
    if mt == 3:
        if i + v > len(b):
            raise ValueError("truncated tstr")
        return b[i:i + v].decode("utf-8"), i + v, b[start:i + v]
    if mt == 4:
        out = []
        for _ in range(v):
            x, i, _ = _strict_item(b, i)
            out.append(x)
        return out, i, b[start:i]
    if mt == 5:
        out = {}
        prev_key = None
        for _ in range(v):
            k, i, k_raw = _strict_item(b, i)
            x, i, _ = _strict_item(b, i)
            if k in out:
                raise ValueError("duplicate map key")
            if prev_key is not None and k_raw <= prev_key:
                raise ValueError("non-canonical map key order (RFC 8949 Section 4.2.1)")
            prev_key = k_raw
            out[k] = x
        return out, i, b[start:i]
    if mt == 6:
        x, i, _ = _strict_item(b, i)
        return cp.Tag(v, x), i, b[start:i]
    raise ValueError("bad major type")


def strict_cbor_all(b):
    x, i, _ = _strict_item(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes")
    return x


def strict_open_sign1(raw):
    t = strict_cbor_all(raw)
    if not isinstance(t, cp.Tag) or t.tag != 18 or not isinstance(t.value, list) or len(t.value) != 4:
        raise ValueError("not strict tag 18 COSE_Sign1")
    prot, unprot, payload, sig = t.value
    if not isinstance(prot, bytes) or not isinstance(unprot, dict) or not isinstance(sig, bytes):
        raise TypeError("invalid COSE_Sign1 component types")
    pmap = strict_cbor_all(prot)
    if not isinstance(pmap, dict):
        raise TypeError("protected header is not a map")
    return prot, unprot, payload, sig, pmap


def payload_citation(header, payload, prof):
    if payload is None:
        return "detached_signing_input_unavailable", "ABSENT", None
    if not isinstance(payload, bytes):
        return "not_covered", "ABSENT", None
    if header.get(3) != prof["inspectable_content_type"]:
        return "not_covered", "ABSENT", None
    v = strict_cbor_all(payload)
    if not isinstance(v, dict):
        return "not_covered", "ABSENT", None
    st_pl, dig_pl = cp.citation(v, prof["payload_citation_key"])
    if prof["payload_citation_key"] in v:
        return "inspected_with_citation", st_pl, dig_pl
    return "inspected_no_citation", "ABSENT", None


def report_exclusive(selected, payload_state, sig_verified, prot_state, prot_digest,
                     pl_state, pl_digest, unprot_present, artifact, exclusive_carriage):
    unprot_status = "PRESENT_IGNORED_AND_REPORTED" if unprot_present else "ABSENT"
    if prot_state == "ABSENT":
        prot_status = "ABSENT"
    elif prot_state == "ONE":
        prot_status = "AUTHENTICATED" if sig_verified else "READ_BUT_UNAUTHENTICATED"
    else:
        prot_status = "MALFORMED"

    if selected == "protected_header" and prot_state == "ONE" and sig_verified:
        auth_match = "MATCHES" if prot_digest == artifact else "DOES_NOT_MATCH"
        scope = "PROTECTED_HEADER_CITATION_ONLY"
    elif (selected == "payload" and payload_state == "inspected_with_citation"
          and pl_state == "ONE" and sig_verified):
        auth_match = "MATCHES" if pl_digest == artifact else "DOES_NOT_MATCH"
        scope = "PAYLOAD_CITATION_ONLY"
    else:
        auth_match = "NOT_EVALUATED"
        scope = "NONE"

    if selected == "protected_header":
        if prot_state == "ABSENT":
            carriage = "NONCONFORMING_MISSING_REQUIRED_CITATION"
        elif prot_state == "ONE":
            if payload_state == "inspected_no_citation" and sig_verified:
                carriage = "CONFORMING"
            elif payload_state == "inspected_with_citation" and sig_verified:
                if exclusive_carriage:
                    carriage = (
                        "NONCONFORMING_DUPLICATE_CARRIAGE"
                        if (pl_state == "ONE" and prot_digest is not None and prot_digest == pl_digest)
                        else "NONCONFORMING_CONFLICTING_CARRIAGE"
                    )
                else:
                    carriage = "CONFORMING"
            elif payload_state in cp.UNOBSERVABLE:
                carriage = "INDETERMINATE"
            else:
                carriage = "INVALID"
        else:
            carriage = "MALFORMED"
    elif selected == "payload":
        if payload_state == "inspected_no_citation":
            carriage = "NONCONFORMING_MISSING_REQUIRED_CITATION"
        elif payload_state == "inspected_with_citation" and pl_state == "ONE" and sig_verified:
            if prot_state == "ABSENT":
                carriage = "CONFORMING"
            elif prot_state == "ONE":
                if exclusive_carriage:
                    carriage = (
                        "NONCONFORMING_DUPLICATE_CARRIAGE"
                        if (prot_digest is not None and prot_digest == pl_digest)
                        else "NONCONFORMING_CONFLICTING_CARRIAGE"
                    )
                else:
                    carriage = "CONFORMING"
            else:
                carriage = "MALFORMED"
        elif payload_state in cp.UNOBSERVABLE:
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


def main(path):
    t_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a"
                          "0ee172f3daa62325af021a68f707511a")
    t_sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a"
                          "84877f1eb8e5d974d873e06522490155"
                          "5fb8821590a33bacc61e39701cf9b46b"
                          "d25bf5f0595bbe24655141438e7a100b")
    check(cp.ed25519_verify(t_pub, b"", t_sig), "self-test RFC 8032 test 1")

    with open(path, "rb") as f:
        raw_file = f.read()
    print(f"vector file  {len(raw_file)} bytes  sha256 {cp.sha(raw_file)}")
    data = json.loads(raw_file)

    k = data["test_only_key"]
    seed = bytes.fromhex(k["seed_hex"])
    check(hashlib.sha256(k["seed_label_ascii"].encode("ascii")).digest() == seed,
          "seed matches SHA-256 of seed_label_ascii")
    pub = cp.ed25519_public_from_seed(seed)
    check(pub.hex() == k["public_key_raw_hex"], "public key derived from seed")
    check(cp.pem_ed25519(k["public_key_pem"]) == pub, "PEM matches public key")

    artifact = hashlib.sha256(data["cited_artifact_utf8"].encode("utf-8")).digest()
    check(artifact.hex() == data["cited_artifact_sha256_hex"], "cited_artifact_sha256_hex matches")
    other = hashlib.sha256(data["other_artifact_utf8"].encode("utf-8")).digest()
    check(other.hex() == data["other_artifact_sha256_hex"] and other != artifact,
          "other_artifact_sha256_hex matches and differs")

    prof = data["profile_for_these_cases"]
    label = prof["citation_header_label"]
    check(isinstance(label, int) and label <= -65537,
          "citation_header_label in COSE private-use range", str(label))
    check(prof.get("exclusive_carriage") is True, "profile: exclusive_carriage=true")
    check(prof.get("deterministic_cbor_payloads") is True, "profile: deterministic_cbor_payloads=true")

    cases = data["cases"]
    check(len(cases) == 6 and len({c["id"] for c in cases}) == 6, "six cases, distinct ids")

    ctis, issub = [], set()
    for n, c in enumerate(cases, 1):
        cid = c["id"]
        tag = f"E{n}"
        print(f"{tag} = {cid}")
        try:
            raw = bytes.fromhex(c["statement_hex"])
        except (ValueError, TypeError) as exc:
            check(False, f"{tag} statement_hex valid hex", str(exc))
            continue
        given = c["given"]
        given_ok = (
            GIVEN.get(cid) == (given.get("selected_carrier"), given.get("payload_state"))
            and len(given) == 2
        )
        check(given_ok, f"{tag} given matches expected case tuple")

        if cid == "noncanonical_cbor_carrier_rejected_strict":
            strict_rejected = False
            try:
                strict_open_sign1(raw)
            except CBOR_ERRORS:
                strict_rejected = True
            check(strict_rejected, f"{tag} strict RFC 8949 Section 4.2.1 decoder rejects non-minimal CBOR")
            try:
                perm = cp.open_sign1(raw)
            except CBOR_ERRORS as exc:
                check(False, f"{tag} permissive control decode ok", str(exc))
                continue
            p_perm, _, pl_perm, sig_perm, h_perm = perm
            claims = h_perm.get(15) if isinstance(h_perm.get(15), dict) else {}
            iss_v, sub_v, cti_v = claims.get(1), claims.get(2), claims.get(7)
            claims_ok = isinstance(iss_v, str) and isinstance(sub_v, str) and isinstance(cti_v, bytes) and bool(cti_v)
            check(claims_ok, f"{tag} CWT claims carry iss, sub, and non-empty bstr cti")
            if claims_ok:
                ctis.append(cti_v)
                issub.add((iss_v, sub_v))
            pl_perm_ok = isinstance(pl_perm, bytes) and len(pl_perm) > 0
            check(pl_perm_ok, f"{tag} attached signing input present")
            check(
                pl_perm_ok and cp.ed25519_verify(pub, cp.to_be_signed(p_perm, pl_perm), sig_perm),
                f"{tag} permissive control confirms Ed25519 signature over non-canonical bytes",
            )
            got = {
                "whole_statement_carriage": "REJECTED_NONCANONICAL_CBOR",
                "authenticated_selected_citation_match": "NOT_EVALUATED",
                "match_scope": "NONE",
                "protected_header_citation": "NOT_EVALUATED",
                "unprotected_citation": "NOT_EVALUATED",
            }
            cp.compare(tag, got, c["expected"])
            continue

        try:
            prot, unprot, payload, sig, header = strict_open_sign1(raw)
            check(True, f"{tag} strict RFC 8949 COSE_Sign1 decode ok")
        except CBOR_ERRORS as exc:
            check(False, f"{tag} strict COSE_Sign1 decode ok", str(exc))
            continue

        claims = header.get(15) if isinstance(header.get(15), dict) else {}
        ctis.append(claims.get(7))
        issub.add((claims.get(1), claims.get(2)))
        alg_ok = is_int(header.get(1), -8)
        check(alg_ok, f"{tag} protected header declares EdDSA (-8)")

        try:
            pl_state, st_pl, dig_pl = payload_citation(header, payload, prof)
        except CBOR_ERRORS as exc:
            check(False, f"{tag} payload citation decode ok", str(exc))
            continue
        check(pl_state == given["payload_state"], f"{tag} payload state matches bytes", pl_state)

        if payload is None:
            sig_ok = False
            check(not cp.ed25519_verify(pub, cp.to_be_signed(prot, b""), sig),
                  f"{tag} detached signature does not verify over empty payload")
        else:
            sig_ok = alg_ok and cp.ed25519_verify(pub, cp.to_be_signed(prot, payload), sig)
            check(sig_ok, f"{tag} Ed25519 signature valid")

        st_p, dig_p = cp.citation(header, label)
        st_u, dig_u = cp.citation(unprot, label)
        check(st_p in ("ABSENT", "ONE") and st_u in ("ABSENT", "ONE"),
              f"{tag} header citations well-formed")

        got = report_exclusive(
            given["selected_carrier"],
            pl_state,
            sig_ok,
            st_p,
            dig_p,
            st_pl,
            dig_pl,
            label in unprot,
            artifact,
            prof["exclusive_carriage"],
        )
        cp.compare(tag, got, c["expected"])

        if cid == "dual_carrier_same_citation_under_exclusive_carriage":
            check(dig_pl == artifact, f"{tag} dual-carrier payload citation equals artifact digest")
        elif cid == "dual_carrier_conflicting_citations_under_exclusive_carriage":
            check(dig_pl == other and dig_pl != artifact,
                  f"{tag} dual-carrier payload citation equals other digest (conflicts with protected)")
        elif cid == "selected_payload_match_with_tampered_unprotected_header":
            check(dig_u == other, f"{tag} unprotected citation equals other digest")
            at = raw.find(other)
            changed = strict_open_sign1(cp.flip(raw, at)) if at >= 0 else None
            check(changed is not None and changed[0] == prot and changed[2] == payload
                  and cp.ed25519_verify(pub, cp.to_be_signed(changed[0], changed[2]), changed[3]),
                  f"{tag} unprotected bit-flip leaves signature valid")
        elif cid == "section13_protected_ref_visible_payload_withheld":
            det = bytes.fromhex(data["generator_disclosure"]["detached_payload_hex"])
            check(cp.sha(det) == data["generator_disclosure"]["detached_payload_sha256_hex"]
                  and cp.ed25519_verify(pub, cp.to_be_signed(prot, det), sig),
                  f"{tag} disclosed detached bytes verify signature")

    check(len(ctis) == 6 and None not in ctis and len(set(ctis)) == 6,
          "all six statements have distinct cti")
    check(len(issub) == 1, "all six statements share iss and sub")
    return cp.summary()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
