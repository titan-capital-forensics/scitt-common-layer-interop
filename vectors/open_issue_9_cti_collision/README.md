# cti_collision triad for Open Issue 9

Three Signed Statements from one issuer, for Open Issue 9 of
draft-mih-scitt-common-layer-00 (which bytes a reference cites once a
Receipt is added). It extends the cti_collision case in
`../open_issue_8_9_vectors.json`, which is left unchanged.

## What is here

| File | Content |
|---|---|
| `generate.py` | Builds the vectors with `cbor2` and `cryptography`, as pinned in `requirements.txt` |
| `cti_collision_triad.json` | The vectors and the expected results |
| `check_triad.py` | Independent check, standard library only: own CBOR reader, own Sig_structure, own Ed25519 |

## The statements

One Ed25519 key signs everything. Its seed is the SHA-256 of the ASCII
label `scitt-common-layer-interop/open_issue_9_cti_collision test-only
Ed25519 seed v1`. The key is for testing only. Ed25519 signatures are
deterministic, so rerunning `generate.py` gives the same bytes.

- `s1` and `s2`: same protected header (iss, sub, iat and the shared cti
  `0102...10`), different payloads (versions `1.0.0` and
  `1.0.0-malicious-patch`). The protected header and payload bytes are
  the same as in the `b39f802` vector; only the key and signatures differ.
- `s3`: same iss and sub, its own cti `1112...20`. Its payload is a
  provenance statement that names the shared cti in `supersedes-cti`
  (key 12, draft-laurie-scitt-tmif-profile-00, Figure 2). It also
  carries two digest references to `s1` under the text keys
  `x-supersedes-tbs` and `x-supersedes-as-registered`. No draft defines
  these two keys; they are here only so both rules can be compared on
  the same statement.
- `s1_transparent`: `s1` with a Receipt placed in the unprotected
  header (label 394). The Receipt is a placeholder byte string, not a
  COSE Receipt, and is not verified.

## Expected results

Pool A holds `s1, s2, s3`. Pool B holds the same after the Receipt is
added: `s1_transparent, s2, s3`. The table shows what the reference in
`s3` selects under each rule.

| Rule | Value used from s3 | Pool A | Pool B |
|---|---|---|---|
| cti | `supersedes-cti` | s1, s2 | s1_transparent, s2 |
| ToBeSigned digest | `x-supersedes-tbs` | s1 | s1_transparent |
| As registered (tag 18 kept, unprotected header `0xa0`, other bytes as held) | `x-supersedes-as-registered` | s1 | s1_transparent |
| SHA-256 of the envelope bytes held | `x-supersedes-as-registered` | s1 | none |

A reference by cti alone selects two statements. A digest over the
whole envelope stops matching once the Receipt is added. The
ToBeSigned and as-registered digests select one statement in both
pools.

## Run

```sh
# from the repository root, with the virtual environment of the Quick Start
.venv/bin/python vectors/open_issue_9_cti_collision/generate.py /tmp/triad.json
cmp /tmp/triad.json vectors/open_issue_9_cti_collision/cti_collision_triad.json

python3 -I vectors/open_issue_9_cti_collision/check_triad.py vectors/open_issue_9_cti_collision/cti_collision_triad.json
```

`check_triad.py` ends with `35 of 35 checks pass`.

## Not covered

- The placeholder Receipt is not a COSE Receipt; no inclusion proof is checked.
- Whether a Transparency Service should refuse a second statement with
  a cti it has already registered is a registration policy question,
  not tested here.

Contributed by Tiago Pinto.
