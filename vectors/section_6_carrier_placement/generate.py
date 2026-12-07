# SPDX-License-Identifier: Apache-2.0
"""Generate the first pair of signed carrier-placement vectors for
Section 6 of draft-mih-scitt-common-layer-00.

The two statements give signed bytes to two cases of the follow-up
fixture posted to the SCITT list on 7 December 2026
(SCITT_Common_Layer_Section6_Followup.json):

  opaque_attached_payload_scoped_match
  detached_signing_input_unavailable_header_read_only

Both carry one citation in the protected header, and both cite the
same artifact digest. One test-only Ed25519 key signs both. Ed25519
signatures are deterministic (RFC 8032), so rerunning this script
yields the same bytes.

Usage: python generate.py [output.json]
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
OPAQUE_LABEL = PREFIX + b"opaque payload v1"
DETACHED_LABEL = PREFIX + b"detached payload v1"

FIXTURE_NAME = "SCITT_Common_Layer_Section6_Followup.json"
FIXTURE_SHA256 = "7b97a674a70e3979e6917b64cd24df1f6eb993aff41fc09afe021d4bd4001b41"
FIXTURE_MESSAGE = "https://mailarchive.ietf.org/arch/msg/scitt/xEam8Ya4MNWOxA5oEhFOcBD3MQA/"

ISS = "https://issuer.example"
SUB = "pkg:generic/svc@1.0"
CT = "application/octet-stream"
IAT = 1796600000
CTI_A = bytes(range(0x21, 0x31))  # 2122...30
CTI_B = bytes(range(0x31, 0x41))  # 3132...40
REF_LABEL = -70003                # private use; stands in for cpb-refs

ARTIFACT = b"SCITT reference example A"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def to_be_signed(protected: bytes, payload: bytes) -> bytes:
    # RFC 9052 Section 4.4, external_aad empty
    return cbor2.dumps(["Signature1", protected, b"", payload])


def protected_header(cti: bytes) -> bytes:
    return cbor2.dumps({
        1: -8,
        3: CT,
        15: {1: ISS, 2: SUB, 6: IAT, 7: cti},
        REF_LABEL: [{1: -16, 2: sha256(ARTIFACT)}],
    })


def main(out_path: str) -> None:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    # Case A: attached payload that is not a CBOR data item. The first
    # byte 0xff cannot begin a well-formed item.
    opaque = b"\xff" + sha256(OPAQUE_LABEL)
    pa = protected_header(CTI_A)
    sig_a = key.sign(to_be_signed(pa, opaque))
    stmt_a = cbor2.dumps(cbor2.CBORTag(18, [pa, {}, opaque, sig_a]))

    # Case B: detached payload. The statement carries nil; the signed
    # bytes are disclosed below for reviewers only.
    detached = sha256(DETACHED_LABEL)
    pb = protected_header(CTI_B)
    sig_b = key.sign(to_be_signed(pb, detached))
    stmt_b = cbor2.dumps(cbor2.CBORTag(18, [pb, {}, None, sig_b]))

    out = {
        "description": "First pair of signed carrier-placement vectors for Section 6 of "
                       "draft-mih-scitt-common-layer-00: one test-only Ed25519 key signs two "
                       "statements that carry the same citation in the protected header, one "
                       "with an attached opaque payload, one with a detached payload.",
        "fixture": {
            "name": FIXTURE_NAME,
            "sha256_hex": FIXTURE_SHA256,
            "list_message": FIXTURE_MESSAGE,
            "note": "The case ids and the expected fields are those of this fixture. "
                    "The fixture itself is not part of this directory.",
        },
        "profile_for_these_cases": {
            "selected_carrier": "protected_header",
            "exclusive_carriage": True,
            "citation_header_label": REF_LABEL,
            "citation_header_label_note": "Private-use label. It stands in for cpb-refs, "
                                          "which has no assigned label.",
        },
        "test_only_key": {
            "seed_label_ascii": SEED_LABEL.decode("ascii"),
            "seed_hex": SEED.hex(),
            "public_key_raw_hex": pub_raw.hex(),
            "public_key_pem": pub_pem,
        },
        "cited_artifact_utf8": ARTIFACT.decode("ascii"),
        "cited_artifact_sha256_hex": sha256(ARTIFACT).hex(),
        "cases": [
            {
                "id": "opaque_attached_payload_scoped_match",
                "statement_hex": stmt_a.hex(),
                "given": {
                    "selected_carrier": "protected_header",
                    "payload_state": "attached_opaque",
                },
                "expected": {
                    "whole_statement_carriage": "INDETERMINATE",
                    "authenticated_selected_citation_match": "MATCHES",
                    "match_scope": "PROTECTED_HEADER_CITATION_ONLY",
                    "protected_header_citation": "AUTHENTICATED",
                    "unprotected_citation": "ABSENT",
                },
            },
            {
                "id": "detached_signing_input_unavailable_header_read_only",
                "statement_hex": stmt_b.hex(),
                "given": {
                    "selected_carrier": "protected_header",
                    "payload_state": "detached_signing_input_unavailable",
                },
                "expected": {
                    "whole_statement_carriage": "INDETERMINATE",
                    "authenticated_selected_citation_match": "NOT_EVALUATED",
                    "match_scope": "NONE",
                    "protected_header_citation": "READ_BUT_UNAUTHENTICATED",
                    "unprotected_citation": "ABSENT",
                },
            },
        ],
        "generator_disclosure": {
            "detached_payload_hex": detached.hex(),
            "detached_payload_sha256_hex": sha256(detached).hex(),
            "note": "The bytes signed in the detached case. A verifier of that case does "
                    "not hold them. They are disclosed so a reviewer can confirm that the "
                    "signature is genuine.",
        },
    }
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(out, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "carrier_placement_pair.json")
