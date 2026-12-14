# SPDX-License-Identifier: Apache-2.0
"""Generate the cti_collision triad (s1, s2, s3) for Open Issue 9.

All three statements are signed by one Ed25519 key derived from a
documented, test-only seed. Ed25519 signatures are deterministic
(RFC 8032), so rerunning this script yields the same bytes.

s1 and s2 reuse the protected header and payload construction of
experiment_c_tmif_detached_and_cti in experiments/run_experiments.py
(same iss, sub, iat and shared cti); only the key, and so the
signatures, differ from vectors/open_issue_8_9_vectors.json.

s3 is a later provenance statement from the same issuer for the same
sub, with its own cti. Its payload references the shared cti through
supersedes-cti (key 12, draft-laurie-scitt-tmif-profile-00, Figure 2),
and also carries two digest references to s1 under text keys that no
draft defines, marked "x-" (see README.md).

Usage: python generate.py [output.json]
"""

import hashlib
import json
import os
import sys
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SEED_LABEL = b"scitt-common-layer-interop/open_issue_9_cti_collision test-only Ed25519 seed v1"
SEED = hashlib.sha256(SEED_LABEL).digest()

ISS = "https://issuer.example"
SUB = "pkg:generic/svc@1.0"
CT = "application/scitt-tmif-provenance+cbor"
SHARED_CTI = bytes(range(1, 17))  # 0102...10, as in run_experiments.py
S3_CTI = bytes(range(17, 33))     # 1112...20
RECEIPT_PLACEHOLDER = b"placeholder-receipt-not-a-cose-receipt"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def to_be_signed(protected: bytes, payload: bytes) -> bytes:
    # RFC 9052 Section 4.4, external_aad empty
    return cbor2.dumps(["Signature1", protected, b"", payload])


def sign1(key, protected: bytes, unprotected: dict, payload: bytes) -> bytes:
    sig = key.sign(to_be_signed(protected, payload))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, sig]))


def provenance_payload(version: str, digest_seed: bytes) -> bytes:
    # Same construction as make_tmif_provenance_cbor in run_experiments.py
    return cbor2.dumps({
        1: 1,
        2: SUB,
        3: version,
        4: "application",
        5: [{1: -16, 2: sha256(digest_seed)}],
        6: 2,
        7: {1: 2, 2: 1796500000, 3: {1: -16, 2: sha256(b"source:" + digest_seed)}},
    })


def protected_header(iat: int, cti: bytes) -> bytes:
    return cbor2.dumps({1: -8, 3: CT, 15: {1: ISS, 2: SUB, 6: iat, 7: cti}})


def main(out_path: str) -> None:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    p12 = protected_header(1796390000, SHARED_CTI)
    pl1 = provenance_payload("1.0.0", b"release-1.0.0")
    pl2 = provenance_payload("1.0.0-malicious-patch", b"malicious-1.0.0")
    s1 = sign1(key, p12, {}, pl1)
    s2 = sign1(key, p12, {}, pl2)

    s1_tbs = sha256(to_be_signed(p12, pl1))
    s1_as_registered = sha256(s1)  # unprotected header is already 0xa0

    p3 = protected_header(1796400000, S3_CTI)
    pl3 = cbor2.dumps({
        1: 1,
        2: SUB,
        3: "1.0.1",
        4: "application",
        5: [{1: -16, 2: sha256(b"release-1.0.1")}],
        6: 1,
        7: {1: 3},
        12: SHARED_CTI,
        "x-supersedes-tbs": {1: -16, 2: s1_tbs},
        "x-supersedes-as-registered": {1: -16, 2: s1_as_registered},
    })
    s3 = sign1(key, p3, {}, pl3)

    # s1 after a Receipt is placed in the unprotected header (label 394, RFC 9943)
    s1_transparent = cbor2.dumps(cbor2.CBORTag(18, [p12, {394: [RECEIPT_PLACEHOLDER]}, pl1,
                                                    cbor2.loads(s1).value[3]]))

    out = {
        "description": "cti_collision triad for draft-mih-scitt-common-layer-00 Open Issue 9: "
                       "one test-only Ed25519 key signs s1, s2 (shared iss, sub, cti) and s3 "
                       "(own cti, references the shared cti and digests of s1).",
        "test_only_key": {
            "seed_label_ascii": SEED_LABEL.decode("ascii"),
            "seed_hex": SEED.hex(),
            "public_key_raw_hex": pub_raw.hex(),
            "public_key_pem": pub_pem,
        },
        "shared_cti_hex": SHARED_CTI.hex(),
        "s3_cti_hex": S3_CTI.hex(),
        "receipt_placeholder_ascii": RECEIPT_PLACEHOLDER.decode("ascii"),
        "statements_hex": {
            "s1": s1.hex(),
            "s2": s2.hex(),
            "s3": s3.hex(),
            "s1_transparent": s1_transparent.hex(),
        },
        "s3_references": {
            "supersedes_cti_hex": SHARED_CTI.hex(),
            "x_supersedes_tbs_sha256_hex": s1_tbs.hex(),
            "x_supersedes_as_registered_sha256_hex": s1_as_registered.hex(),
        },
        "pools": {
            "A_registered": ["s1", "s2", "s3"],
            "B_after_receipt": ["s1_transparent", "s2", "s3"],
        },
        "expected_selection": {
            "cti": {"A_registered": ["s1", "s2"], "B_after_receipt": ["s1_transparent", "s2"]},
            "tbs": {"A_registered": ["s1"], "B_after_receipt": ["s1_transparent"]},
            "as_registered": {"A_registered": ["s1"], "B_after_receipt": ["s1_transparent"]},
            "envelope_bytes_held": {"A_registered": ["s1"], "B_after_receipt": []},
        },
    }
    safe_out_path = Path(out_path).resolve(strict=False)
    root_dir = Path(os.path.abspath(os.sep)).resolve(strict=False)
    if not out_path or "\x00" in out_path or not safe_out_path.is_relative_to(root_dir):
        raise ValueError(f"Unsafe output path: {out_path}")
    with open(safe_out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(out, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "cti_collision_triad.json")
