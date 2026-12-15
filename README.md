# SCITT Common-Layer Independent Verifiers & Interop Vectors

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18210/badge)](https://www.bestpractices.dev/en/projects/18210)

Independent Python (`stdlib` CBOR parser, zero `cbor2`) and Rust (`#![forbid(unsafe_code)]`, hand-written RFC 8949 parser) verifiers for `b7n0de/proofbundle` (`d6772f582730a5184d99d34c8dc6fe79bdd03a99`), together with reproducible interoperability vectors for `draft-mih-scitt-common-layer-00` (Section 6 carrier placement, Open Issues 8 and 9) and `draft-laurie-scitt-tmif-profile-00` (Section 3.2).

## Quick Start

```sh
# 1. Create isolated virtual environment and install pinned dependencies
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Verify upstream baseline and Python clean-room verifier (zero cbor2 imports in py_cleanroom/)
.venv/bin/python upstream_b7n0de/verify.py upstream_b7n0de
.venv/bin/python py_cleanroom/verify_cleanroom.py verify upstream_b7n0de
.venv/bin/python py_cleanroom/verify_cleanroom.py verify-triad vectors/open_issue_9_cti_collision/cti_collision_triad.json
.venv/bin/python py_cleanroom/verify_cleanroom.py verify-placement vectors/section_6_carrier_placement/carrier_placement_pair.json
.venv/bin/python py_cleanroom/verify_cleanroom.py verify-placement vectors/section_6_carrier_placement/carrier_placement_remaining.json
.venv/bin/python py_cleanroom/verify_cleanroom.py verify-placement vectors/section_6_carrier_placement/carrier_placement_exclusive_followup.json
.venv/bin/python py_cleanroom/test_cleanroom.py

# 3. Build and run safe Rust clean-room verifier (#![forbid(unsafe_code)], zero external CBOR crate)
cd rust_verifier
cargo test --release
cargo run --release -- verify ../upstream_b7n0de
cargo run --release -- verify-triad ../vectors/open_issue_9_cti_collision/cti_collision_triad.json
cargo run --release -- verify-placement ../vectors/section_6_carrier_placement/carrier_placement_pair.json
cargo run --release -- verify-placement ../vectors/section_6_carrier_placement/carrier_placement_remaining.json
cargo run --release -- verify-placement ../vectors/section_6_carrier_placement/carrier_placement_exclusive_followup.json
cd ..

# 4. Run standalone checkers (stdlib-only verifiers)
python3 -I vectors/open_issue_9_cti_collision/check_triad.py vectors/open_issue_9_cti_collision/cti_collision_triad.json
python3 -I vectors/section_6_carrier_placement/check_placement.py vectors/section_6_carrier_placement/carrier_placement_pair.json
python3 -I vectors/section_6_carrier_placement/check_remaining.py vectors/section_6_carrier_placement/carrier_placement_remaining.json
python3 -I vectors/section_6_carrier_placement/check_exclusive_followup.py vectors/section_6_carrier_placement/carrier_placement_exclusive_followup.json

# 5. Run reproducible experiments, 5x5 confusion matrix, Z3 proofs, and isolated cross-profile checks
.venv/bin/python experiments/run_experiments.py
.venv/bin/python experiments/fuzz_10k.py
.venv/bin/python experiments/z3_invariants.py
.venv/bin/python experiments/citation_confusion_matrix.py
python3 -I cross_profile/mmr_sha384_check.py
python3 -I cross_profile/jcs_rfc8785_check.py
```

> **Provisional Private-Use Label Notice (`Section 6`):** Both `vectors/section_6_carrier_placement/carrier_placement_pair.json` and `vectors/section_6_carrier_placement/carrier_placement_remaining.json` use COSE private-use header label `-70003` (`<= -65537` per RFC 9052) strictly as a non-normative stand-in for `cpb-refs` until IANA assigns a permanent label. Both `py_cleanroom` and `rust_verifier` read the placeholder label dynamically from `profile_for_these_cases.citation_header_label` (never hardcoded) and require it to remain in the private-use range.

## Measured Results Summary

| Check / Experiment | Result |
|---|---|
| Upstream `b7n0de/proofbundle` (`d6772f58`) | `3/3` statements and `2/2` references reproduced in both Python (`41/41` checks) and Rust (`11/11` unit tests + full verify) |
| `64` generated outer-framing variants of `01-original.cose.hex` | `64/64` Ed25519 signatures valid; `62/64` diverge between structural `0xa0` byte-span splicing (`CCF §2.2` / `MMR §4.1`) and `cbor2 6.3.0` (`loads`/`dumps(..., canonical=False)`); `--strict` RFC 8949 §4.2.1 accepts `1/64` |
| Dual-mode `10,000`-case differential fuzz (Python vs Rust) | `0` divergences in `--strict` (`2,030` accepted / `7,970` rejected) and `0` divergences in `--allow-noncanonical` (`2,056` accepted / `7,944` rejected) |
| `ES256` `(r, n - s)` malleability & re-signing | Accepted by default in both OpenSSL (`cryptography 51.0.1`) and Rust `p256 0.13.2`; `ToBeSigned` unchanged while `0xa0` changes |
| Detached embargoed `TMIF §3.2` (`payload = nil`) | `ToBeSigned` uncomputable without detached bytes; `0xa0` matches across `Receipt` (`394`) attachment |
| `vectors/open_issue_9_cti_collision/` triad (`b6ed3e6b09aa`) | **3 independent verifiers pass 100% (`strict` RFC 8949 §4.2.1):** Tiago stdlib (`35/35`), TITAN Python cleanroom (`verify-triad`, `70/70`), and TITAN Rust `#![forbid(unsafe_code)]` (`verify-triad`, `56/56`); `vectors/open_issue_8_9_vectors.json` (`b39f802`) untouched (`e2ea74154bd1`) |
| `vectors/section_6_carrier_placement/` pair (`687487aa3c01`) | **3 independent verifiers pass 100% (`strict` RFC 8949 §4.2.1):** Tiago stdlib (`45/45`), TITAN Python cleanroom (`verify-placement`, `52/52`), and TITAN Rust `#![forbid(unsafe_code)]` `verify_strict()` (`verify-placement`, `51/51`) |
| `vectors/section_6_carrier_placement/` remaining six (`080f00fa9677`) | **3 independent verifiers pass 100% (`strict` RFC 8949 §4.2.1):** Tiago stdlib (`96/96`), TITAN Python cleanroom (`verify-placement`, `129/129` + `57/57` unit & damaged-vector refusal tests), and TITAN Rust `#![forbid(unsafe_code)]` `verify_strict()` (`verify-placement`, `128/128` + `14/14` unit & damaged-vector refusal tests) |
| `vectors/section_6_carrier_placement/` exclusive follow-up (`C7`, `C8`, `C8a`–`C8d`) | **3 independent verifiers pass 100% (`strict` RFC 8949 §4.2.1):** stdlib (`82/82`), TITAN Python cleanroom (`verify-placement`, `126/126` + `64/64` unit & damaged-vector refusal tests), and TITAN Rust `#![forbid(unsafe_code)]` `verify_strict()` (`verify-placement`, `125/125` + `15/15` unit & damaged-vector refusal tests) |
| Formal Z3 SMT invariants (`I1`–`I8`) | `8/8` proved (`all_proved: true`) |
| `5x5` Section 6 citation-confusion & downgrade matrix | `25/25` cells verified across Python, Rust, and Z3 `I8` (`0` divergences) |
| Isolated `cross_profile/` checks (`MMR_SHA384` `-43` & `RFC 8785` JCS) | `13/13` `MMR_SHA384` (21-leaf + negative 32B downgrade refusal) and `14/14` RFC 8785 JCS SHA-256 checks pass (`python3 -I`, isolated from `-00` verifiers) |

## License, Attribution & Contact

Original code in this repository is licensed under `Apache-2.0` (see [LICENSE](LICENSE)) by `TITAN Capital Forensics LLC` (`audit@titancapitalforensics.com`); `upstream_b7n0de/` contains verbatim files from `b7n0de/proofbundle@d6772f582730a5184d99d34c8dc6fe79bdd03a99` redistributed under the original `MIT License` (see [NOTICE](NOTICE) and [upstream_b7n0de/LICENSE](upstream_b7n0de/LICENSE)).
