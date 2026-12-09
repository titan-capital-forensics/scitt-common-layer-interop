# SPDX-License-Identifier: Apache-2.0
"""Generate signed Section 6 exclusive-carriage follow-up vectors (C7, C8, C8a-C8d).

Uses the same test-only Ed25519 key as carrier_placement_pair.json and
carrier_placement_remaining.json, provisional private-use header label -70003,
and the application/cbor + x-refs payload convention. Ed25519 signatures are
deterministic (RFC 8032), so rerunning yields identical bytes.

Usage: python generate_exclusive_followup.py [output.json]
"""

import hashlib
import json
import sys

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PREFIX = b"scitt-common-layer-interop/section_6_carrier_placement "
SEED_LABEL = PREFIX + b"test-only Ed25519 seed v1"
SEED = hashlib.sha256(SEED_LABEL).digest()

ISS = "https://issuer.example"
SUB = "pkg:generic/svc@1.0"
CT_CBOR = "application/cbor"
IAT = 1796600000
REF_LABEL = -70003        # private use; provisional stand-in for cpb-refs
PAYLOAD_KEY = "x-refs"    # local vector convention; not defined by any draft

ARTIFACT = b"SCITT reference example A"
OTHER = b"SCITT reference example B"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def enc(x) -> bytes:
    return cbor2.dumps(x, canonical=True)


def cti(first: int) -> bytes:
    return bytes((first + i) % 256 for i in range(16))


def cit(artifact: bytes) -> list:
    return [{1: -16, 2: sha256(artifact)}]


def to_be_signed(protected: bytes, payload: bytes) -> bytes:
    # RFC 9052 Section 4.4, external_aad empty
    return enc(["Signature1", protected, b"", payload])


def statement(key, header: dict, unprotected: dict, payload, detached=None) -> bytes:
    protected = enc(header)
    signed = payload if payload is not None else detached
    sig = key.sign(to_be_signed(protected, signed))
    return enc(cbor2.CBORTag(18, [protected, unprotected, payload, sig]))


def noncanonical_statement(key, header: dict, unprotected: dict, payload: bytes) -> bytes:
    """Encode COSE_Sign1 with non-minimal outer Tag 18 (0xd8 0x12) over a valid signature."""
    protected = enc(header)
    sig = key.sign(to_be_signed(protected, payload))
    return b"\xd8\x12\x84" + enc(protected) + enc(unprotected) + enc(payload) + enc(sig)


def cwt(first: int) -> dict:
    return {1: ISS, 2: SUB, 6: IAT, 7: cti(first)}


def main(out_path: str) -> None:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    pl_a = enc({1: "section 6 carrier placement", PAYLOAD_KEY: cit(ARTIFACT)})
    pl_b = enc({1: "section 6 carrier placement", PAYLOAD_KEY: cit(OTHER)})
    pl_withheld = enc({1: "section 6 carrier placement", 2: "withheld detached payload"})

    # Non-minimal CBOR map payload: integer key 1 encoded as 0x18 0x01 instead of 0x01
    pl_noncanon = (
        b"\xa2\x18\x01"
        + enc("section 6 carrier placement")
        + enc(PAYLOAD_KEY)
        + enc(cit(ARTIFACT))
    )

    s_c7 = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0xA1)}, {}, pl_a)
    s_c8 = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0xB1), REF_LABEL: cit(ARTIFACT)}, {}, pl_a)
    s_c8a = statement(
        key,
        {1: -8, 3: CT_CBOR, 15: cwt(0xC1)},
        {REF_LABEL: cit(OTHER)},
        pl_a,
    )
    s_c8b = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0xD1), REF_LABEL: cit(ARTIFACT)}, {}, pl_b)
    s_c8c = noncanonical_statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0xE1)}, {}, pl_noncanon)
    s_c8d = statement(
        key,
        {1: -8, 3: CT_CBOR, 15: cwt(0xF1), REF_LABEL: cit(ARTIFACT)},
        {},
        None,
        detached=pl_withheld,
    )

    def case(cid, stmt, carrier, state, carriage, match, scope, prot, unprot):
        return {
            "id": cid,
            "statement_hex": stmt.hex(),
            "given": {"selected_carrier": carrier, "payload_state": state},
            "expected": {
                "whole_statement_carriage": carriage,
                "authenticated_selected_citation_match": match,
                "match_scope": scope,
                "protected_header_citation": prot,
                "unprotected_citation": unprot,
            },
        }

    out = {
        "description": (
            "Signed Section 6 exclusive-carriage follow-up and adversarial vectors "
            "(C7, C8, C8a-C8d) for draft-mih-scitt-common-layer-00 profile evaluation. "
            "Exclusive carriage is scoped to this profile and is not asserted globally."
        ),
        "profile_for_these_cases": {
            "exclusive_carriage": True,
            "deterministic_cbor_payloads": True,
            "deterministic_cbor_payloads_note": (
                "This profile requires RFC 8949 Section 4.2 deterministic CBOR encoding "
                "for inspected application/cbor payloads; draft-mih-scitt-common-layer-00 "
                "Section 11 item 8 leaves this open globally."
            ),
            "selected_carrier_note": (
                "The selected carrier differs between cases and is given with each case."
            ),
            "citation_header_label": REF_LABEL,
            "citation_header_label_note": (
                "Private-use label standing in for cpb-refs until permanent assignment."
            ),
            "inspectable_content_type": CT_CBOR,
            "payload_citation_key": PAYLOAD_KEY,
            "payload_citation_note": (
                "Vector convention only: application/cbor map payloads carry citations "
                "under this key."
            ),
        },
        "test_only_key": {
            "seed_label_ascii": SEED_LABEL.decode("ascii"),
            "seed_hex": SEED.hex(),
            "public_key_raw_hex": pub_raw.hex(),
            "public_key_pem": pub_pem,
        },
        "cited_artifact_utf8": ARTIFACT.decode("ascii"),
        "cited_artifact_sha256_hex": sha256(ARTIFACT).hex(),
        "other_artifact_utf8": OTHER.decode("ascii"),
        "other_artifact_sha256_hex": sha256(OTHER).hex(),
        "cases": [
            case(
                "selected_payload_inspected_and_citation_matches",
                s_c7,
                "payload",
                "inspected_with_citation",
                "CONFORMING",
                "MATCHES",
                "PAYLOAD_CITATION_ONLY",
                "ABSENT",
                "ABSENT",
            ),
            case(
                "dual_carrier_same_citation_under_exclusive_carriage",
                s_c8,
                "protected_header",
                "inspected_with_citation",
                "NONCONFORMING_DUPLICATE_CARRIAGE",
                "MATCHES",
                "PROTECTED_HEADER_CITATION_ONLY",
                "AUTHENTICATED",
                "ABSENT",
            ),
            case(
                "selected_payload_match_with_tampered_unprotected_header",
                s_c8a,
                "payload",
                "inspected_with_citation",
                "CONFORMING",
                "MATCHES",
                "PAYLOAD_CITATION_ONLY",
                "ABSENT",
                "PRESENT_IGNORED_AND_REPORTED",
            ),
            case(
                "dual_carrier_conflicting_citations_under_exclusive_carriage",
                s_c8b,
                "protected_header",
                "inspected_with_citation",
                "NONCONFORMING_CONFLICTING_CARRIAGE",
                "MATCHES",
                "PROTECTED_HEADER_CITATION_ONLY",
                "AUTHENTICATED",
                "ABSENT",
            ),
            case(
                "noncanonical_cbor_carrier_rejected_strict",
                s_c8c,
                "payload",
                "noncanonical_cbor_rejected",
                "REJECTED_NONCANONICAL_CBOR",
                "NOT_EVALUATED",
                "NONE",
                "NOT_EVALUATED",
                "NOT_EVALUATED",
            ),
            case(
                "section13_protected_ref_visible_payload_withheld",
                s_c8d,
                "protected_header",
                "detached_signing_input_unavailable",
                "INDETERMINATE",
                "NOT_EVALUATED",
                "NONE",
                "READ_BUT_UNAUTHENTICATED",
                "ABSENT",
            ),
        ],
        "generator_disclosure": {
            "detached_payload_hex": pl_withheld.hex(),
            "detached_payload_sha256_hex": sha256(pl_withheld).hex(),
            "note": (
                "Disclosed detached bytes for section13_protected_ref_visible_payload_withheld "
                "so reviewers can verify signature authenticity offline."
            ),
        },
    }
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(out, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(
        sys.argv[1]
        if len(sys.argv) > 1
        else "carrier_placement_exclusive_followup.json"
    )
