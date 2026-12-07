# SPDX-License-Identifier: Apache-2.0
"""Independent check of carrier_placement_remaining.json.

Standard library only. The CBOR reader, the Sig_structure encoder, the
Ed25519 code and the reporting rule are those of check_placement.py in
this directory, imported unchanged. Reads the JSON as data.

For each case the payload state given with the case is first compared
with what the bytes show. Then the five reporting fields are worked out
from the signed bytes and compared with the expected fields.

With a second argument, the classified inputs and the expected fields
of the list fixture named in the vector file are compared with what was
worked out here. The fixture is read as data and is not part of this
directory.

Usage: python3 -I check_remaining.py carrier_placement_remaining.json [fixture.json]
"""
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_placement as cp  # noqa: E402

check = cp.check
CBOR_ERRORS = (ValueError, IndexError, TypeError, UnicodeDecodeError)

# selected carrier and payload state of each case id, as in the fixture
GIVEN = {
    "hash_envelope_preimage_unavailable_scoped_match":
        ("protected_header", "hash_payload_with_preimage_unavailable"),
    "opaque_attached_payload_scoped_mismatch":
        ("protected_header", "attached_opaque"),
    "selected_payload_unavailable":
        ("payload", "detached_signing_input_unavailable"),
    "selected_payload_inspected_and_citation_absent":
        ("payload", "inspected_no_citation"),
    "unprotected_only_matches_bytes_but_is_not_used":
        ("protected_header", "inspected_no_citation"),
    "protected_reference_and_inspected_payload_has_no_citation":
        ("protected_header", "inspected_no_citation"),
}

STATE_FOR = {
    "detached": "detached_signing_input_unavailable",
    "hash_envelope": "hash_payload_with_preimage_unavailable",
    "opaque": "attached_opaque",
    "inspected_no_citation": "inspected_no_citation",
}


def is_int(x, value):
    return x == value and not isinstance(x, bool)


def payload_kind(header, unprot, payload, prof):
    """What the bytes show about the payload: (kind, detail)."""
    if payload is None:
        return "detached", "payload is nil"
    if 258 in header:
        # RFC 9995: payload is the digest, 258 protected, no label 3
        if (is_int(header[258], -16) and isinstance(payload, bytes)
                and len(payload) == 32
                and 3 not in header and 3 not in unprot
                and not any(k in unprot for k in (258, 259, 260))):
            return "hash_envelope", "label 258 is SHA-256, payload is 32 bytes"
        return "not_covered", "hash envelope not well formed"
    if not isinstance(payload, bytes):
        return "not_covered", "payload is not a byte string"
    ct = header.get(3)
    if ct == prof["inspectable_content_type"]:
        try:
            v = cp.cbor_all(payload)
        except CBOR_ERRORS:
            return "not_covered", "application/cbor payload does not decode"
        if not isinstance(v, dict):
            return "not_covered", "application/cbor payload is not a map"
        if prof["payload_citation_key"] in v:
            return "inspected_with_citation", "payload map carries the key"
        return "inspected_no_citation", "payload map without the key"
    if ct == "application/octet-stream" and not cp.is_cbor_item(payload):
        return "opaque", "octet-stream payload that is not CBOR"
    return "not_covered", "payload kind not covered"


def main(path, fixture_path=None):
    t_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a"
                          "0ee172f3daa62325af021a68f707511a")
    t_sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a"
                          "84877f1eb8e5d974d873e06522490155"
                          "5fb8821590a33bacc61e39701cf9b46b"
                          "d25bf5f0595bbe24655141438e7a100b")
    t_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc4"
                           "4449c5697b326919703bac031cae7f60")
    check(cp.ed25519_verify(t_pub, b"", t_sig), "self-test RFC 8032 test 1")
    check(not cp.ed25519_verify(t_pub, b"x", t_sig),
          "self-test RFC 8032 test 1, changed message refused")
    check(cp.ed25519_public_from_seed(t_seed) == t_pub,
          "self-test RFC 8032 test 1, public key from seed")

    raw_file = open(path, "rb").read()
    print("vector file  %d bytes  sha256 %s" % (len(raw_file), cp.sha(raw_file)))
    data = json.loads(raw_file)

    k = data["test_only_key"]
    seed = bytes.fromhex(k["seed_hex"])
    check(hashlib.sha256(k["seed_label_ascii"].encode("ascii")).digest() == seed,
          "seed is SHA-256 of the documented label")
    pub = cp.ed25519_public_from_seed(seed)
    check(pub.hex() == k["public_key_raw_hex"], "public key derived from seed")
    check(cp.pem_ed25519(k["public_key_pem"]) == pub, "PEM holds the same key")

    artifact = hashlib.sha256(data["cited_artifact_utf8"].encode("utf-8")).digest()
    check(artifact.hex() == data["cited_artifact_sha256_hex"],
          "artifact digest is SHA-256 of the artifact text", artifact.hex())
    other = hashlib.sha256(data["other_artifact_utf8"].encode("utf-8")).digest()
    check(other.hex() == data["other_artifact_sha256_hex"] and other != artifact,
          "other artifact digest is SHA-256 of the other text", other.hex())

    prof = data["profile_for_these_cases"]
    label = prof["citation_header_label"]
    pkey = prof["payload_citation_key"]
    check(isinstance(label, int) and label < -65536,
          "citation label is in the COSE private-use range", str(label))
    check(prof["exclusive_carriage"] is True, "profile: exclusive carriage")
    cases = data["cases"]
    check(len(cases) == 6 and len({c["id"] for c in cases}) == 6,
          "six cases, distinct ids")

    seen = {}    # id -> what was worked out, for the fixture comparison
    ctis, issub = [], set()
    for n, c in enumerate(cases, 1):
        tag = "C%d" % n
        print("%s = %s" % (tag, c["id"]))
        raw = bytes.fromhex(c["statement_hex"])
        opened = cp.decode(tag, raw)
        if opened is None:
            for name in ("given", "alg", "payload state", "authentication",
                         "protected citation", "unprotected citation") + cp.FIELDS:
                check(False, "%s %s" % (tag, name), "not worked out")
            continue
        prot, unprot, payload, sig, header = opened
        claims = header.get(15) if isinstance(header.get(15), dict) else {}
        ctis.append(claims.get(7))
        issub.add((claims.get(1), claims.get(2)))

        given = c["given"]
        given_ok = GIVEN.get(c["id"]) == (given.get("selected_carrier"),
                                          given.get("payload_state"))
        check(given_ok and len(given) == 2,
              "%s given carrier and payload state are those of this case id" % tag)
        alg = is_int(header.get(1), -8)
        check(alg, "%s protected header declares EdDSA (-8)" % tag)

        kind, detail = payload_kind(header, unprot, payload, prof)
        state_ok = given_ok and STATE_FOR.get(kind) == given["payload_state"]
        check(state_ok, "%s given payload state is what the bytes show" % tag,
              "%s: %s" % (given["payload_state"], detail))

        if payload is None:
            auth = cp.MISSING_INPUT
            auth_ok = not cp.ed25519_verify(pub, cp.to_be_signed(prot, b""), sig)
            check(auth_ok, "%s signing input not held; signature does not "
                           "verify over an empty payload" % tag)
        else:
            auth = cp.VERIFIED
            auth_ok = alg and cp.ed25519_verify(
                pub, cp.to_be_signed(prot, payload), sig)
            check(auth_ok, "%s signature valid over the attached payload" % tag)

        st_p, dig_p = cp.citation(header, label)
        check(st_p in ("ABSENT", "ONE"), "%s protected header citation is absent "
              "or exactly one well-formed citation" % tag, st_p)
        st_u, dig_u = cp.citation(unprot, label)
        check(st_u in ("ABSENT", "ONE"), "%s unprotected header citation is "
              "absent or exactly one well-formed citation" % tag, st_u)

        if state_ok and auth_ok and st_p != "MALFORMED" and st_u != "MALFORMED":
            got = cp.report(given["selected_carrier"], given["payload_state"],
                            dig_p, label in unprot, auth, artifact)
            cp.compare(tag, got, c["expected"])
            seen[c["id"]] = {
                "selected_carrier": given["selected_carrier"],
                "payload_state": given["payload_state"],
                "protected_header_citation": dig_p,
                "unprotected_header_citation": dig_u,
                "enclosing_statement_authentication": auth,
            }
        else:
            for f in cp.FIELDS:
                check(False, "%s %s" % (tag, f),
                      "not worked out: a check above failed")

        # ---- checks particular to a case
        cid = c["id"]
        g = data["generator_disclosure"]
        if cid == "hash_envelope_preimage_unavailable_scoped_match":
            check(dig_p == artifact, "%s citation is the artifact digest" % tag)
            pre = bytes.fromhex(g["hash_envelope_preimage_hex"])
            check(cp.sha(pre) == g["hash_envelope_preimage_sha256_hex"]
                  and hashlib.sha256(pre).digest() == payload,
                  "control: %s payload is SHA-256 of the disclosed preimage" % tag)
        elif cid == "opaque_attached_payload_scoped_mismatch":
            check(dig_p == other and dig_p != artifact,
                  "%s citation is the other artifact digest" % tag)
        elif cid == "selected_payload_unavailable":
            det = bytes.fromhex(g["detached_payload_hex"])
            check(cp.sha(det) == g["detached_payload_sha256_hex"],
                  "control: disclosed detached bytes have the stated digest")
            check(alg and cp.ed25519_verify(pub, cp.to_be_signed(prot, det), sig),
                  "control: %s signature is valid over the disclosed "
                  "detached bytes" % tag)
            try:
                hidden = cp.cbor_all(det)
            except CBOR_ERRORS:
                hidden = None
            st_h, dig_h = (cp.citation(hidden, pkey)
                           if isinstance(hidden, dict) else ("MALFORMED", None))
            check(st_h == "ONE" and dig_h == artifact,
                  "control: the disclosed payload carries one citation of the "
                  "artifact under the payload key")
        elif cid == "unprotected_only_matches_bytes_but_is_not_used":
            check(dig_u == artifact,
                  "%s unprotected citation equals the artifact digest" % tag)
            at = raw.find(artifact)
            ok = False
            if at >= 0 and prot.find(artifact) < 0:
                changed = cp.decode(tag + " with changed unprotected citation",
                                    cp.flip(raw, at))
                if changed is not None:
                    p2, u2, pl2, s2, h2 = changed
                    ok = (p2 == prot and u2 != unprot
                          and cp.ed25519_verify(pub, cp.to_be_signed(p2, pl2), s2))
            else:
                check(False, "%s with changed unprotected citation decodes" % tag)
            check(ok, "%s signature still verifies when one bit of the "
                      "unprotected citation changes" % tag)
        elif cid == "protected_reference_and_inspected_payload_has_no_citation":
            check(dig_p == artifact, "%s citation is the artifact digest" % tag)
            at = prot.find(artifact)
            check(at >= 0 and not cp.ed25519_verify(
                pub, cp.to_be_signed(cp.flip(prot, at), payload), sig),
                "%s signature fails when one bit of the citation changes" % tag)

    check(len(ctis) == 6 and None not in ctis and len(set(ctis)) == 6,
          "the six statements have different cti")
    check(len(issub) == 1 and None not in next(iter(issub), (None,)),
          "the six statements share iss and sub")

    if fixture_path:
        raw_fx = open(fixture_path, "rb").read()
        print("fixture file  %d bytes  sha256 %s" % (len(raw_fx), cp.sha(raw_fx)))
        check(cp.sha(raw_fx) == data["fixture"]["sha256_hex"],
              "fixture is the file named in the vector file")
        fx = json.loads(raw_fx)
        check(bytes.fromhex(fx["cited_artifact_sha256"]) == artifact,
              "fixture cites the same artifact digest")
        names = {bytes.fromhex(v): n
                 for n, v in fx["declared_citation_values"].items()}
        names[None] = None
        fxc = {x["id"]: x for x in fx["cases"]}
        for c in cases:
            cid = c["id"]
            s = seen.get(cid)
            mine = None if s is None else dict(
                s, protected_header_citation=names.get(
                    s["protected_header_citation"], "unknown"),
                unprotected_header_citation=names.get(
                    s["unprotected_header_citation"], "unknown"))
            check(cid in fxc and mine == fxc[cid]["classified_input"],
                  "fixture classified input of %s is what the bytes show" % cid)
            check(cid in fxc and c["expected"] == fxc[cid]["expected"],
                  "expected fields of %s equal the fixture's" % cid)

    return cp.summary()


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
