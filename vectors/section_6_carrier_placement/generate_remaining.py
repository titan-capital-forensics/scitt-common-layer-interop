# SPDX-License-Identifier: Apache-2.0
"""Generate signed carrier-placement vectors for the remaining six
cases of the Section 6 follow-up fixture posted to the SCITT list on
7 December 2026 (SCITT_Common_Layer_Section6_Followup.json):

  hash_envelope_preimage_unavailable_scoped_match
  opaque_attached_payload_scoped_mismatch
  selected_payload_unavailable
  selected_payload_inspected_and_citation_absent
  unprotected_only_matches_bytes_but_is_not_used
  protected_reference_and_inspected_payload_has_no_citation

The first two cases of the fixture are in carrier_placement_pair.json,
which this script does not touch. The key is the test-only key of that
pair. Ed25519 signatures are deterministic (RFC 8032), so rerunning this
script yields the same bytes.

Usage: python generate_remaining.py [output.json]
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
PREIMAGE = PREFIX + b"hash envelope preimage v1"

FIXTURE_NAME = "SCITT_Common_Layer_Section6_Followup.json"
FIXTURE_SHA256 = "7b97a674a70e3979e6917b64cd24df1f6eb993aff41fc09afe021d4bd4001b41"
FIXTURE_MESSAGE = "https://mailarchive.ietf.org/arch/msg/scitt/xEam8Ya4MNWOxA5oEhFOcBD3MQA/"

ISS = "https://issuer.example"
SUB = "pkg:generic/svc@1.0"
CT_OPAQUE = "application/octet-stream"
CT_CBOR = "application/cbor"
IAT = 1796600000
REF_LABEL = -70003        # private use; stands in for cpb-refs
PAYLOAD_KEY = "x-refs"    # no draft defines it; marked "x-" as in the triad

ARTIFACT = b"SCITT reference example A"
OTHER = b"SCITT reference example B"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def enc(x) -> bytes:
    return cbor2.dumps(x, canonical=True)


def cti(first: int) -> bytes:
    return bytes(range(first, first + 16))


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


def cwt(first: int) -> dict:
    return {1: ISS, 2: SUB, 6: IAT, 7: cti(first)}


def main(out_path: str) -> None:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    opaque = b"\xff" + sha256(OPAQUE_LABEL)   # same bytes as in the pair
    plain = enc({1: "section 6 carrier placement", 2: "payload without a citation"})
    hidden = enc({1: "section 6 carrier placement", PAYLOAD_KEY: cit(ARTIFACT)})

    # RFC 9995 hash envelope: payload is the digest of the preimage,
    # label 258 in the protected header, no label 3.
    s_hash = statement(key, {1: -8, 15: cwt(0x41), 258: -16, 259: CT_OPAQUE,
                             REF_LABEL: cit(ARTIFACT)}, {}, sha256(PREIMAGE))
    s_mismatch = statement(key, {1: -8, 3: CT_OPAQUE, 15: cwt(0x51),
                                 REF_LABEL: cit(OTHER)}, {}, opaque)
    s_hidden = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0x61)}, {}, None,
                         detached=hidden)
    s_absent = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0x71)}, {}, plain)
    s_unprot = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0x81)},
                         {REF_LABEL: cit(ARTIFACT)}, plain)
    s_conform = statement(key, {1: -8, 3: CT_CBOR, 15: cwt(0x91),
                                REF_LABEL: cit(ARTIFACT)}, {}, plain)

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

    missing = "NONCONFORMING_MISSING_REQUIRED_CITATION"
    only = "PROTECTED_HEADER_CITATION_ONLY"
    out = {
        "description": "Signed carrier-placement vectors for the remaining six cases of "
                       "the Section 6 follow-up fixture for draft-mih-scitt-common-layer-00. "
                       "Same test-only key and same artifact as carrier_placement_pair.json.",
        "fixture": {
            "name": FIXTURE_NAME,
            "sha256_hex": FIXTURE_SHA256,
            "list_message": FIXTURE_MESSAGE,
            "note": "The case ids and the expected fields are those of this fixture. "
                    "The fixture itself is not part of this directory.",
        },
        "profile_for_these_cases": {
            "exclusive_carriage": True,
            "selected_carrier_note": "The selected carrier differs between cases and is "
                                     "given with each case.",
            "citation_header_label": REF_LABEL,
            "citation_header_label_note": "Private-use label. It stands in for cpb-refs, "
                                          "which has no assigned label.",
            "inspectable_content_type": CT_CBOR,
            "payload_citation_key": PAYLOAD_KEY,
            "payload_citation_note": "Convention of these vectors only: a payload is "
                                     "inspected when the content type is application/cbor "
                                     "and the payload is a CBOR map, and a citation in it "
                                     "would sit under this key. No draft defines the key.",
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
            case("hash_envelope_preimage_unavailable_scoped_match", s_hash,
                 "protected_header", "hash_payload_with_preimage_unavailable",
                 "INDETERMINATE", "MATCHES", only, "AUTHENTICATED", "ABSENT"),
            case("opaque_attached_payload_scoped_mismatch", s_mismatch,
                 "protected_header", "attached_opaque",
                 "INDETERMINATE", "DOES_NOT_MATCH", only, "AUTHENTICATED", "ABSENT"),
            case("selected_payload_unavailable", s_hidden,
                 "payload", "detached_signing_input_unavailable",
                 "INDETERMINATE", "NOT_EVALUATED", "NONE", "ABSENT", "ABSENT"),
            case("selected_payload_inspected_and_citation_absent", s_absent,
                 "payload", "inspected_no_citation",
                 missing, "NOT_EVALUATED", "NONE", "ABSENT", "ABSENT"),
            case("unprotected_only_matches_bytes_but_is_not_used", s_unprot,
                 "protected_header", "inspected_no_citation",
                 missing, "NOT_EVALUATED", "NONE", "ABSENT",
                 "PRESENT_IGNORED_AND_REPORTED"),
            case("protected_reference_and_inspected_payload_has_no_citation", s_conform,
                 "protected_header", "inspected_no_citation",
                 "CONFORMING", "MATCHES", only, "AUTHENTICATED", "ABSENT"),
        ],
        "generator_disclosure": {
            "detached_payload_hex": hidden.hex(),
            "detached_payload_sha256_hex": sha256(hidden).hex(),
            "hash_envelope_preimage_hex": PREIMAGE.hex(),
            "hash_envelope_preimage_sha256_hex": sha256(PREIMAGE).hex(),
            "note": "The detached bytes signed in selected_payload_unavailable, and the "
                    "preimage whose digest is the payload of the hash envelope case. A "
                    "verifier of those cases does not hold them. They are disclosed so a "
                    "reviewer can confirm that the vectors are genuine.",
        },
    }
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(out, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "carrier_placement_remaining.json")
