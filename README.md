# SCITT Common-Layer Independent Verifiers & Interop Vectors

Independent Python (`stdlib` CBOR parser, zero `cbor2`) and Rust (`#![forbid(unsafe_code)]`, hand-written RFC 8949 parser) verifiers for `b7n0de/proofbundle` (`d6772f582730a5184d99d34c8dc6fe79bdd03a99`), together with reproducible interoperability vectors for `draft-mih-scitt-common-layer-00` (Open Issues 8 and 9) and `draft-laurie-scitt-tmif-profile-00` (Section 3.2).

## Quick Start

```sh
# 1. Python clean-room verifier (requires only cryptography; zero cbor2)
python3 py_cleanroom/verify_cleanroom.py verify upstream_b7n0de
python3 py_cleanroom/test_cleanroom.py

# 2. Rust clean-room verifier (#![forbid(unsafe_code)], zero external CBOR crate)
cd rust_verifier
cargo test --release
cargo run --release -- verify ../upstream_b7n0de
cd ..

# 3. Reproducible experiments, dual-mode 10K differential fuzz, and Z3 proofs
.venv/bin/python experiments/run_experiments.py
python3 experiments/fuzz_10k.py
python3 experiments/z3_invariants.py
```

## Measured Results Summary

| Check / Experiment | Result |
|---|---|
| Upstream `b7n0de/proofbundle` (`d6772f58`) | `3/3` statements and `2/2` references reproduced in both Python (`41/41` checks) and Rust (`11/11` unit tests + full verify) |
| `64` generated outer-framing variants of `01-original.cose.hex` | `64/64` Ed25519 signatures valid; `62/64` diverge between structural `0xa0` byte-span splicing (`CCF §2.2` / `MMR §4.1`) and `cbor2 6.3.0` (`loads`/`dumps(..., canonical=False)`); `--strict` RFC 8949 §4.2.1 accepts `1/64` |
| Dual-mode `10,000`-case differential fuzz (Python vs Rust) | `0` divergences in `--strict` (`2,030` accepted / `7,970` rejected) and `0` divergences in `--allow-noncanonical` (`2,056` accepted / `7,944` rejected) |
| `ES256` `(r, n - s)` malleability & re-signing | Accepted by default in both OpenSSL (`cryptography 51.0.1`) and Rust `p256 0.13.2`; `ToBeSigned` unchanged while `0xa0` changes |
| Detached embargoed `TMIF §3.2` (`payload = nil`) | `ToBeSigned` uncomputable without detached bytes; `0xa0` matches across `Receipt` (`394`) attachment |
| Formal Z3 SMT invariants (`I1`–`I6`) | `6/6` proved (`all_proved: true`) |

## License & Contact

Apache-2.0 — `TITAN Capital Forensics LLC` (`audit@titancapitalforensics.com`)
