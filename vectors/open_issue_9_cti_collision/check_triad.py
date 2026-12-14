# SPDX-License-Identifier: Apache-2.0
"""Independent check of cti_collision_triad.json.

Standard library only, no cbor2 and no cryptography: own CBOR reader,
own Sig_structure encoder, own Ed25519 (RFC 8032) key derivation and
verification, self-tested on RFC 8032 test 1. Reads the JSON as data.

Usage: python3 -I check_triad.py cti_collision_triad.json
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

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
    if mt == 7:
        if v == 22:
            return None, i
        if v in (20, 21):
            return v == 21, i
        raise ValueError("unsupported simple/float")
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


def sign1_spans(raw):
    """Byte spans of the four COSE_Sign1 elements inside tag 18."""
    mt, tag, i = _head(raw, 0)
    if mt != 6 or tag != 18:
        raise ValueError("not tag 18")
    mt, n, i = _head(raw, i)
    if mt != 4 or n != 4:
        raise ValueError("not a 4-element array")
    spans = []
    for _ in range(4):
        _, j = cbor_item(raw, i)
        spans.append((i, j))
        i = j
    if i != len(raw):
        raise ValueError("trailing bytes")
    return spans


def as_registered(raw):
    """Envelope with tag 18 kept, unprotected header as 0xa0, the other
    three elements as the bytes held (not re-encoded)."""
    sp = sign1_spans(raw)
    return raw[:sp[1][0]] + b"\xa0" + raw[sp[1][1]:]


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


# ------------------------------------------------------------ checks
RESULTS = []


def check(ok, name, detail=""):
    RESULTS.append(bool(ok))
    print("%s  %s%s" % ("OK  " if ok else "FAIL", name,
                        ("  " + detail) if detail else ""))


def _validate_cli_path(raw_path: str) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid CLI path")
    resolved = Path(raw_path).resolve(strict=False)
    root_dir = Path(os.path.abspath(os.sep)).resolve(strict=False)
    if not resolved.is_relative_to(root_dir):
        raise ValueError(f"Path outside filesystem root: {resolved}")
    return resolved


def main(path):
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

    safe_path = _validate_cli_path(path)
    with open(safe_path, "rb") as fh:
        raw_file = fh.read()
    print("vector file  %d bytes  sha256 %s" % (len(raw_file), sha(raw_file)))
    data = json.loads(raw_file)

    k = data["test_only_key"]
    seed = bytes.fromhex(k["seed_hex"])
    check(hashlib.sha256(k["seed_label_ascii"].encode("ascii")).digest() == seed,
          "seed is SHA-256 of the documented label")
    pub = ed25519_public_from_seed(seed)
    check(pub.hex() == k["public_key_raw_hex"], "public key derived from seed")
    check(pem_ed25519(k["public_key_pem"]) == pub, "PEM holds the same key")

    st = {n: bytes.fromhex(h) for n, h in data["statements_hex"].items()}
    o = {n: open_sign1(b) for n, b in st.items()}
    shared = bytes.fromhex(data["shared_cti_hex"])
    cti3 = bytes.fromhex(data["s3_cti_hex"])

    for n in ("s1", "s2", "s3", "s1_transparent"):
        p, _, pl, g, _ = o[n]
        check(ed25519_verify(pub, to_be_signed(p, pl), g), "%s signature valid" % n)
    check(not ed25519_verify(pub, to_be_signed(o["s2"][0], o["s2"][2]), o["s1"][3]),
          "s1 signature does not verify over s2 content")

    c1, c2, c3 = (o[n][4].get(15, {}) for n in ("s1", "s2", "s3"))
    check(c1.get(1) == c2.get(1) == c3.get(1), "same iss in s1, s2, s3", repr(c1.get(1)))
    check(c1.get(2) == c2.get(2) == c3.get(2), "same sub in s1, s2, s3", repr(c1.get(2)))
    check(c1.get(7) == c2.get(7) == shared, "s1 and s2 share the cti", shared.hex())
    check(c3.get(7) == cti3 and cti3 != shared, "s3 has its own cti", cti3.hex())
    check(o["s1"][0] == o["s2"][0], "s1 and s2 protected header bytes identical")
    check(o["s1"][2] != o["s2"][2], "s1 and s2 payloads differ")
    for n in ("s1", "s2", "s3"):
        check(o[n][1] == {}, "%s unprotected header empty" % n)

    pl3 = cbor_all(o["s3"][2])
    refs = data["s3_references"]
    tbs1 = sha(to_be_signed(o["s1"][0], o["s1"][2]))
    check(pl3.get(12) == shared and refs["supersedes_cti_hex"] == shared.hex(),
          "s3 supersedes-cti (key 12) is the shared cti")
    check(pl3.get("x-supersedes-tbs", {}).get(2, b"").hex() == tbs1
          == refs["x_supersedes_tbs_sha256_hex"],
          "s3 x-supersedes-tbs is the ToBeSigned digest of s1", tbs1)
    ar1 = sha(as_registered(st["s1"]))
    check(pl3.get("x-supersedes-as-registered", {}).get(2, b"").hex() == ar1
          == refs["x_supersedes_as_registered_sha256_hex"],
          "s3 x-supersedes-as-registered is the as-registered digest of s1", ar1)

    t = o["s1_transparent"]
    check(t[0] == o["s1"][0] and t[2] == o["s1"][2] and t[3] == o["s1"][3],
          "s1_transparent keeps s1 protected header, payload and signature")
    check(list(t[1].keys()) == [394], "s1_transparent unprotected header holds 394 only")
    check(sha(st["s1_transparent"]) != sha(st["s1"]),
          "envelope digest changes when the Receipt is added")
    check(as_registered(st["s1_transparent"]) == st["s1"],
          "as-registered bytes of s1_transparent equal s1")

    # what each rule selects, per pool
    def key_of(rule, n):
        p, _, pl, _, cl = o[n]
        if rule == "cti":
            return cl.get(15, {}).get(7)
        if rule == "tbs":
            return sha(to_be_signed(p, pl))
        if rule == "as_registered":
            return sha(as_registered(st[n]))
        if rule == "envelope_bytes_held":
            return sha(st[n])
        raise ValueError(rule)

    target = {"cti": pl3.get(12),
              "tbs": pl3["x-supersedes-tbs"][2].hex(),
              "as_registered": pl3["x-supersedes-as-registered"][2].hex(),
              "envelope_bytes_held": pl3["x-supersedes-as-registered"][2].hex()}
    exp = data["expected_selection"]
    for rule in ("cti", "tbs", "as_registered", "envelope_bytes_held"):
        for pool, members in data["pools"].items():
            got = [n for n in members if n != "s3" and key_of(rule, n) == target[rule]]
            check(got == exp[rule][pool], "%-19s %-15s selects" % (rule, pool),
                  ",".join(got) or "none")

    print("note: the Receipt in s1_transparent is a placeholder and is not verified")
    n_ok = sum(RESULTS)
    print("%d of %d checks pass" % (n_ok, len(RESULTS)))
    return 0 if n_ok == len(RESULTS) else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
