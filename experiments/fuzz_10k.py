#!/usr/bin/env python3
"""10,000-case seeded adversarial CBOR/COSE differential fuzz harness (dual mode):
Python clean-room verifier vs Safe Rust clean-room verifier in BOTH:
  - strict mode (RFC 8949 §4.2.1 Deterministic CBOR, default)
  - allow-noncanonical mode
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM = ROOT / "upstream_b7n0de"
PY_BIN = sys.executable
PY_VERIFIER = ROOT / "py_cleanroom" / "verify_cleanroom.py"
RUST_BIN = ROOT / "rust_verifier" / "target" / "release" / "scitt-common-layer-verifier"


def load_seeds() -> list[bytes]:
    seeds = []
    for name in ("01-original.cose.hex", "02-audit.cose.hex", "03-correction.cose.hex"):
        hx = "".join((UPSTREAM / name).read_text(encoding="ascii").split())
        seeds.append(bytes.fromhex(hx))
    return seeds


def generate_mutations(seeds: list[bytes], total: int = 10_000, seed_val: int = 20261204) -> list[str]:
    rng = random.Random(seed_val)
    cases: list[str] = []

    handcrafted = [
        b"\xf8\x14",  # invalid 2-byte simple < 32
        b"\x18\x05",  # non-minimal uint
        b"\x62\xc0\xaf",  # overlong UTF-8
        b"\x63\xed\xa0\x80",  # UTF-16 surrogate
        (b"\x81" * 200) + b"\x00",  # depth 200
        b"\xd2\x84\x43\xa1\x01\x27\xa0\x41\x01\x41\x02",  # minimal valid COSE_Sign1
        b"\x84\x43\xa1\x01\x27\xa0\x41\x01\x41\x02",  # untagged COSE_Sign1
        b"\xd2\x84\x43\xa1\x01\x27\xa0\xf6\x41\x02",  # detached nil payload
        b"\xd2\x84\x43\xa1\x01\x27\xa2\x01\x61a\xf9\x3c\x00\x61b\x41\x01\x41\x02",  # dup 1 vs 1.0
        b"\xd2\x84\x43\xa1\x01\x27\xa2\x20\x61a\xf5\x61b\x41\x01\x41\x02",  # distinct -1 vs true
        b"\xd2\x84\x43\xa1\x01\x27\xa2\x01\x61a\xf5\x61b\x41\x01\x41\x02",  # dup 1 vs true
        b"\xd2\x84\x43\xa1\x01\x27\xa0\x5f\x5f\xff\xff\x41\x02",  # nested indef bstr
        b"\xd2\x84\x43\xa1\x01\x27\xa0\x5f\x41\xaa\x41\xbb\xff\x41\x02",  # valid indef bstr
        b"\xd8\x12\x9f\x43\xa1\x01\x27\xbf\xff\xf6\x41\x02\xff",  # non-min tag + indef arr/map + nil
        b"\xd2\x84\x43\xa1\x01\x27\xa0\x41\x01\x41\x02\x00",  # trailing byte
        b"\xd3\x84\x43\xa1\x01\x27\xa0\x41\x01\x41\x02",  # wrong tag 19
        (b"\x81" * 20) + b"\x00",  # depth > 16
    ]
    for h in handcrafted:
        cases.append(h.hex())

    while len(cases) < total:
        base = bytearray(rng.choice(seeds))
        op = rng.randrange(7)
        if op == 0 and len(base) > 2:
            cut = rng.randrange(1, len(base))
            mut = bytes(base[:cut])
        elif op == 1:
            for _ in range(rng.randint(1, 3)):
                pos = rng.randrange(len(base))
                base[pos] ^= 1 << rng.randrange(8)
            mut = bytes(base)
        elif op == 2:
            mut = bytes(base) + bytes(rng.randrange(256) for _ in range(rng.randint(1, 5)))
        elif op == 3:
            base[0] = rng.choice([0xD2, 0xD3, 0xD8, 0x84, 0x9F, 0xF8, 0x1E])
            mut = bytes(base)
        elif op == 4:
            pos = rng.randrange(min(len(base), 140))
            base[pos] = rng.choice([0xA0, 0xBF, 0xFF, 0xF6, 0x5F, 0x7F])
            mut = bytes(base)
        elif op == 5:
            pos = rng.randrange(len(base))
            base.insert(pos, rng.randrange(256))
            mut = bytes(base)
        else:
            mut = bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
        cases.append(mut.hex())
    return cases


def run_mode(cases: list[str], allow_noncanonical: bool) -> dict:
    payload_text = "\n".join(cases) + "\n"
    py_cmd = [PY_BIN, str(PY_VERIFIER), "inspect-batch"]
    rust_cmd = [str(RUST_BIN), "inspect-batch"]
    if allow_noncanonical:
        py_cmd.append("--allow-noncanonical")
        rust_cmd.append("--allow-noncanonical")

    py_proc = subprocess.run(py_cmd, input=payload_text, text=True, capture_output=True, check=True)
    rust_proc = subprocess.run(rust_cmd, input=payload_text, text=True, capture_output=True, check=True)

    py_lines = [json.loads(line) for line in py_proc.stdout.splitlines() if line.strip()]
    rust_lines = [json.loads(line) for line in rust_proc.stdout.splitlines() if line.strip()]
    if not (len(py_lines) == len(cases) == len(rust_lines)):
        raise RuntimeError(f"Line count mismatch: py={len(py_lines)} cases={len(cases)} rust={len(rust_lines)}")

    accepted = 0
    rejected = 0
    divergences = []
    for idx, (p, r) in enumerate(zip(py_lines, rust_lines)):
        if p["ok"] != r["ok"]:
            divergences.append({"idx": idx, "reason": "ok_mismatch", "py": p, "rust": r, "hex": cases[idx][:80]})
            continue
        if p["ok"]:
            accepted += 1
            required = ("tagged", "sha256_whole", "sha256_tbs", "sha256_raw_splice_0xa0", "sha256_canonical_0xa0")
            missing_p = [k for k in required if k not in p]
            missing_r = [k for k in required if k not in r]
            if missing_p or missing_r:
                divergences.append({"idx": idx, "reason": "missing_field", "missing_p": missing_p, "missing_r": missing_r})
                continue
            for field in required:
                if p[field] != r[field]:
                    divergences.append({"idx": idx, "reason": f"field_{field}", "py": p, "rust": r})
                    break
        else:
            rejected += 1

    return {
        "mode": "allow_noncanonical" if allow_noncanonical else "strict",
        "total_cases": len(cases),
        "accepted": accepted,
        "rejected": rejected,
        "divergences": len(divergences),
        "sample_divergences": divergences[:5],
    }


def main() -> int:
    seeds = load_seeds()
    cases = generate_mutations(seeds, total=10_000)
    strict_res = run_mode(cases, allow_noncanonical=False)
    noncanon_res = run_mode(cases, allow_noncanonical=True)

    summary = {"strict": strict_res, "allow_noncanonical": noncanon_res}
    out_path = ROOT / "experiments" / "fuzz_results.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if (strict_res["divergences"] == 0 and noncanon_res["divergences"] == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
