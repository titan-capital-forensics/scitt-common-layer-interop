# SPDX-License-Identifier: Apache-2.0
"""Independent check of carrier_placement_pair.json.

Standard library only, no cbor2 and no cryptography: own CBOR reader,
own Sig_structure encoder, own Ed25519 (RFC 8032) key derivation and
verification, self-tested on RFC 8032 test 1. Reads the JSON as data.

For each case the five reporting fields are worked out from the signed
bytes, the selected carrier and the payload state given with the case,
and compared with the expected fields.

With a second argument, the same reporting rule is also run over the
classified inputs of the list fixture named in the vector file, and
compared with its expected fields. The fixture is read as data and is
not part of this directory.

Usage: python3 -I check_placement.py carrier_placement_pair.json [fixture.json]
"""
import base64
import hashlib
import json
import sys

# ------------------------------------------------------------ Ed25519
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G_, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G_ * H % P, F * G_ % P, E * H % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _eq(a, b):
    return ((a[0] * b[2] - b[0] * a[2]) % P == 0
            and (a[1] * b[2] - b[1] * a[2]) % P == 0)


def _decode_point(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def _encode_point(pt):
    zi = pow(pt[2], P - 2, P)
    x, y = pt[0] * zi % P, pt[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


G = _decode_point((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def ed25519_public_from_seed(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_mul(a, G))


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    A = _decode_point(pub)
    R = _decode_point(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(),
                       "little") % L
    return _eq(_mul(s, G), _add(R, _mul(h, A)))


# ------------------------------------------------------------ CBOR
class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def _head(b, i):
    ib = b[i]
    mt, ai = ib >> 5, ib & 31
    i += 1
    if ai < 24:
        return mt, ai, i
    n = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
    if n is None:
        raise ValueError("indefinite or reserved length at %d" % (i - 1))
    return mt, int.from_bytes(b[i:i + n], "big"), i + n


def cbor_item(b, i=0):
    if b[i] >> 5 == 7:
        # only false, true and nil in their one-byte form; a float such
        # as f9 0016 must not be read as nil
        if b[i] == 0xf6:
            return None, i + 1
        if b[i] in (0xf4, 0xf5):
            return b[i] == 0xf5, i + 1
        raise ValueError("unsupported simple value or float at %d" % i)
    mt, v, i = _head(b, i)
    if mt == 0:
        return v, i
    if mt == 1:
        return -1 - v, i
    if mt == 2:
        return bytes(b[i:i + v]), i + v
    if mt == 3:
        return b[i:i + v].decode("utf-8"), i + v
    if mt == 4:
        out = []
        for _ in range(v):
            x, i = cbor_item(b, i)
            out.append(x)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(v):
            k, i = cbor_item(b, i)
            x, i = cbor_item(b, i)
            if k in out:
                raise ValueError("duplicate map key")
            out[k] = x
        return out, i
    if mt == 6:
        x, i = cbor_item(b, i)
        return Tag(v, x), i
    raise ValueError("bad major type")


def cbor_all(b):
    x, i = cbor_item(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes")
    return x


def enc_head(mt, n):
    if n < 24:
        return bytes([(mt << 5) | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([(mt << 5) | ai]) + n.to_bytes(size, "big")
    raise ValueError("too long")


def enc_bstr(x):
    return enc_head(2, len(x)) + x


def enc_tstr(s):
    x = s.encode("utf-8")
    return enc_head(3, len(x)) + x


def to_be_signed(protected, payload):
    """RFC 9052 Section 4.4, Sig_structure for COSE_Sign1, empty aad."""
    return (enc_head(4, 4) + enc_tstr("Signature1") + enc_bstr(protected)
            + enc_bstr(b"") + enc_bstr(payload))


def open_sign1(raw):
    t = cbor_all(raw)
    if not isinstance(t, Tag) or t.tag != 18:
        raise ValueError("not tag 18")
    prot, unprot, payload, sig = t.value
    return prot, unprot, payload, sig, cbor_all(prot)


def pem_ed25519(pem):
    body = "".join(l for l in pem.strip().splitlines()
                   if not l.startswith("-----"))
    der = base64.b64decode(body)
    prefix = bytes.fromhex("302a300506032b6570032100")
    if len(der) != 44 or der[:12] != prefix:
        raise ValueError("not an Ed25519 SubjectPublicKeyInfo")
    return der[12:]


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------ reporting
FIELDS = ("whole_statement_carriage", "authenticated_selected_citation_match",
          "match_scope", "protected_header_citation", "unprotected_citation")
UNOBSERVABLE = ("attached_opaque", "hash_payload_with_preimage_unavailable",
                "detached_signing_input_unavailable")
VERIFIED = "VERIFIED"
MISSING_INPUT = "NOT_EVALUATED_MISSING_SIGNING_INPUT"


def report(selected, payload_state, prot_digest, unprot_present, auth, artifact):
    """Five reporting fields for a profile that requires one signed
    citation in the selected carrier and exclusive carriage.

    prot_digest is the digest cited in the protected header, or None.
    Citations in the unprotected header are never used for matching.
    """
    if payload_state not in UNOBSERVABLE + ("inspected_no_citation",):
        raise ValueError("payload state not covered: %r" % (payload_state,))
    if auth not in (VERIFIED, MISSING_INPUT):
        raise ValueError("authentication state not covered: %r" % (auth,))
    out = {}
    out["unprotected_citation"] = ("PRESENT_IGNORED_AND_REPORTED"
                                   if unprot_present else "ABSENT")
    if prot_digest is None:
        out["protected_header_citation"] = "ABSENT"
    elif auth == VERIFIED:
        out["protected_header_citation"] = "AUTHENTICATED"
    else:
        out["protected_header_citation"] = "READ_BUT_UNAUTHENTICATED"

    if (selected == "protected_header" and prot_digest is not None
            and auth == VERIFIED):
        out["authenticated_selected_citation_match"] = (
            "MATCHES" if prot_digest == artifact else "DOES_NOT_MATCH")
        out["match_scope"] = "PROTECTED_HEADER_CITATION_ONLY"
    else:
        out["authenticated_selected_citation_match"] = "NOT_EVALUATED"
        out["match_scope"] = "NONE"

    missing = "NONCONFORMING_MISSING_REQUIRED_CITATION"
    if selected == "protected_header":
        if prot_digest is None:
            carriage = missing
        elif payload_state == "inspected_no_citation":
            carriage = "CONFORMING"
        else:
            carriage = "INDETERMINATE"
    elif selected == "payload":
        carriage = (missing if payload_state == "inspected_no_citation"
                    else "INDETERMINATE")
    else:
        raise ValueError("carrier not covered: %r" % (selected,))
    out["whole_statement_carriage"] = carriage
    return out


def is_cbor_item(b):
    try:
        cbor_all(b)
        return True
    except (ValueError, IndexError, UnicodeDecodeError):
        return False


def citation(header, label):
    """(state, digest) for the label in a header.

    ABSENT when the label is not there. ONE with the digest when the
    value is a list of exactly one map {1: -16, 2: 32-byte string} and
    nothing else. MALFORMED for anything else, including extra entries.
    """
    if label not in header:
        return "ABSENT", None
    e = header[label]
    if (not isinstance(e, list) or len(e) != 1 or not isinstance(e[0], dict)
            or sorted(repr(k) for k in e[0]) != ["1", "2"]
            or e[0][1] != -16 or isinstance(e[0][1], bool)
            or not isinstance(e[0][2], bytes) or len(e[0][2]) != 32):
        return "MALFORMED", None
    return "ONE", e[0][2]


def flip(b, at):
    return b[:at] + bytes([b[at] ^ 1]) + b[at + 1:]


# ------------------------------------------------------------ checks
RESULTS = []


def check(ok, name, detail=""):
    RESULTS.append(bool(ok))
    print("%s  %s%s" % ("OK  " if ok else "FAIL", name,
                        ("  " + detail) if detail else ""))


def compare(tag, got, exp):
    for f in FIELDS:
        check(got[f] == exp[f], "%s %s" % (tag, f), got[f])


def decode(tag, raw):
    """open_sign1, or None with a failed check when the bytes are not a
    COSE_Sign1 this reader accepts."""
    try:
        t = open_sign1(raw)
        if not isinstance(t[4], dict) or not isinstance(t[1], dict):
            raise ValueError("header is not a map")
    except (ValueError, IndexError, TypeError, UnicodeDecodeError) as e:
        check(False, "%s decodes as COSE_Sign1" % tag, str(e))
        return None
    check(True, "%s decodes as COSE_Sign1" % tag)
    return t


def summary():
    n_ok = sum(RESULTS)
    print("%d of %d checks pass" % (n_ok, len(RESULTS)))
    return 0 if n_ok == len(RESULTS) else 1


def main(path, fixture_path=None):
    t_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a"
                          "0ee172f3daa62325af021a68f707511a")
    t_sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a"
                          "84877f1eb8e5d974d873e06522490155"
                          "5fb8821590a33bacc61e39701cf9b46b"
                          "d25bf5f0595bbe24655141438e7a100b")
    t_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc4"
                           "4449c5697b326919703bac031cae7f60")
    check(ed25519_verify(t_pub, b"", t_sig), "self-test RFC 8032 test 1")
    check(not ed25519_verify(t_pub, b"x", t_sig),
          "self-test RFC 8032 test 1, changed message refused")
    check(ed25519_public_from_seed(t_seed) == t_pub,
          "self-test RFC 8032 test 1, public key from seed")

    raw_file = open(path, "rb").read()
    print("vector file  %d bytes  sha256 %s" % (len(raw_file), sha(raw_file)))
    data = json.loads(raw_file)

    k = data["test_only_key"]
    seed = bytes.fromhex(k["seed_hex"])
    check(hashlib.sha256(k["seed_label_ascii"].encode("ascii")).digest() == seed,
          "seed is SHA-256 of the documented label")
    pub = ed25519_public_from_seed(seed)
    check(pub.hex() == k["public_key_raw_hex"], "public key derived from seed")
    check(pem_ed25519(k["public_key_pem"]) == pub, "PEM holds the same key")

    artifact = hashlib.sha256(data["cited_artifact_utf8"].encode("utf-8")).digest()
    check(artifact.hex() == data["cited_artifact_sha256_hex"],
          "artifact digest is SHA-256 of the artifact text", artifact.hex())

    prof = data["profile_for_these_cases"]
    label = prof["citation_header_label"]
    check(label < -65536, "citation label is in the COSE private-use range",
          str(label))
    check(prof["selected_carrier"] == "protected_header"
          and prof["exclusive_carriage"] is True,
          "profile: protected header selected, exclusive carriage")
    cases = {c["id"]: c for c in data["cases"]}
    check(len(cases) == 2 == len(data["cases"]), "two cases, distinct ids")

    # ---- case A: attached opaque payload
    ca = cases["opaque_attached_payload_scoped_match"]
    raw_a = bytes.fromhex(ca["statement_hex"])
    opened_a = decode("A", raw_a)
    if opened_a is None:
        return summary()
    pa, ua, pla, sa, ha = opened_a
    check(ua == {}, "A unprotected header empty")
    check(isinstance(pla, bytes) and len(pla) > 0, "A payload attached",
          "%d bytes" % len(pla))
    check(not is_cbor_item(pla), "A payload is not a well-formed CBOR item")
    check(ha.get(3) == "application/octet-stream",
          "A content type is application/octet-stream")
    given_a = ca["given"] == {"selected_carrier": prof["selected_carrier"],
                              "payload_state": "attached_opaque"}
    check(given_a, "A given: profile carrier, payload state attached_opaque")
    alg_a = ha.get(1) == -8 and not isinstance(ha.get(1), bool)
    check(alg_a, "A protected header declares EdDSA (-8)")
    ok_a = alg_a and ed25519_verify(pub, to_be_signed(pa, pla), sa)
    check(ok_a, "A signature valid over the attached payload")
    st_a, dig_a = citation(ha, label)
    check(st_a == "ONE",
          "A protected header carries exactly one well-formed citation", st_a)
    check(dig_a == artifact, "A citation is the artifact digest")
    at = pa.find(dig_a) if dig_a else -1
    check(at >= 0 and not ed25519_verify(pub, to_be_signed(flip(pa, at), pla), sa),
          "A signature fails when one bit of the citation changes")
    if ok_a and given_a and st_a == "ONE":
        got_a = report(ca["given"]["selected_carrier"],
                       ca["given"]["payload_state"],
                       dig_a, label in ua, VERIFIED, artifact)
        compare("A", got_a, ca["expected"])
    else:
        for f in FIELDS:
            check(False, "A %s" % f, "not worked out: a check above failed")

    # ---- case B: detached payload, signing input not held
    cb = cases["detached_signing_input_unavailable_header_read_only"]
    raw_b = bytes.fromhex(cb["statement_hex"])
    opened_b = decode("B", raw_b)
    if opened_b is None:
        return summary()
    pb, ub, plb, sb, hb = opened_b
    check(ub == {}, "B unprotected header empty")
    check(plb is None, "B payload is nil (detached)")
    given_b = cb["given"] == {"selected_carrier": prof["selected_carrier"],
                              "payload_state":
                                  "detached_signing_input_unavailable"}
    check(given_b, "B given: profile carrier, payload state "
                   "detached_signing_input_unavailable")
    alg_b = hb.get(1) == -8 and not isinstance(hb.get(1), bool)
    check(alg_b, "B protected header declares EdDSA (-8)")
    st_b, dig_b = citation(hb, label)
    check(st_b == "ONE", "B protected header carries exactly one well-formed "
                         "citation, read without authentication", st_b)
    check(dig_b == artifact,
          "B citation read from the header is the artifact digest")
    check(not ed25519_verify(pub, to_be_signed(pb, b""), sb),
          "B signature does not verify over an empty payload")
    if plb is None and given_b and st_b == "ONE":
        got_b = report(cb["given"]["selected_carrier"],
                       cb["given"]["payload_state"],
                       dig_b, label in ub, MISSING_INPUT, artifact)
        compare("B", got_b, cb["expected"])
    else:
        for f in FIELDS:
            check(False, "B %s" % f, "not worked out: a check above failed")

    # ---- the pair
    check(dig_a is not None and dig_a == dig_b,
          "A and B cite the same artifact digest")
    check(ha.get(15, {}).get(7) != hb.get(15, {}).get(7), "A and B have different cti")
    check(ha.get(15, {}).get(1) == hb.get(15, {}).get(1)
          and ha.get(15, {}).get(2) == hb.get(15, {}).get(2),
          "A and B share iss and sub")

    # ---- reviewer control, outside case B
    g = data["generator_disclosure"]
    det = bytes.fromhex(g["detached_payload_hex"])
    check(sha(det) == g["detached_payload_sha256_hex"],
          "control: disclosed detached bytes have the stated digest")
    check(alg_b and ed25519_verify(pub, to_be_signed(pb, det), sb),
          "control: B signature is valid over the disclosed detached bytes")
    check(not ed25519_verify(pub, to_be_signed(pa, det), sa),
          "control: A signature does not verify when only its payload is "
          "replaced by the detached bytes")

    # ---- optional: the list fixture, read as data
    if fixture_path:
        raw_fx = open(fixture_path, "rb").read()
        print("fixture file  %d bytes  sha256 %s" % (len(raw_fx), sha(raw_fx)))
        check(sha(raw_fx) == data["fixture"]["sha256_hex"],
              "fixture is the file named in the vector file")
        fx = json.loads(raw_fx)
        fx_art = bytes.fromhex(fx["cited_artifact_sha256"])
        check(fx_art == artifact, "fixture cites the same artifact digest")
        vals = fx["declared_citation_values"]
        n = 0
        for c in fx["cases"]:
            ci = c["classified_input"]
            p = ci["protected_header_citation"]
            got = report(ci["selected_carrier"], ci["payload_state"],
                         None if p is None else bytes.fromhex(vals[p]),
                         ci["unprotected_header_citation"] is not None,
                         ci["enclosing_statement_authentication"], fx_art)
            for f in FIELDS:
                check(got[f] == c["expected"][f], "fixture %s %s" % (c["id"], f))
                n += 1
        for cid, c in cases.items():
            fxc = [x for x in fx["cases"] if x["id"] == cid]
            check(len(fxc) == 1 and fxc[0]["expected"] == c["expected"],
                  "expected fields of %s equal the fixture's" % cid)
        print("fixture fields compared: %d" % n)

    return summary()


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
