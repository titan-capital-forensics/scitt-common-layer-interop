# Signed carrier-placement vectors for Section 6: first pair

Two Signed Statements for Section 6 of draft-mih-scitt-common-layer-00
(where a reference is carried, and what a verifier can report). They
give signed bytes to two cases of the follow-up fixture that Songbo Bu
posted to the SCITT list on 7 December 2026:

- `opaque_attached_payload_scoped_match`
- `detached_signing_input_unavailable_header_read_only`

The fixture works on classified inputs and says so. This directory adds
COSE_Sign1 bytes for the two cases proposed as the first pair, with one
shared artifact digest. The other six cases have no signed bytes yet.

The fixture is `SCITT_Common_Layer_Section6_Followup.json`, SHA-256
`7b97a674a70e3979e6917b64cd24df1f6eb993aff41fc09afe021d4bd4001b41`,
attached to
https://mailarchive.ietf.org/arch/msg/scitt/xEam8Ya4MNWOxA5oEhFOcBD3MQA/ .
It is not copied here. The case ids and the expected fields are taken
from it unchanged.

## What is here

| File | Content |
|---|---|
| `generate.py` | Builds the vectors with `cbor2` and `cryptography`, as pinned in `requirements.txt` |
| `carrier_placement_pair.json` | The two statements, what is given with each case, and the expected fields |
| `check_placement.py` | Independent check, standard library only: own CBOR reader, own Sig_structure, own Ed25519 |

## The statements

One Ed25519 key signs both. Its seed is the SHA-256 of the ASCII label
`scitt-common-layer-interop/section_6_carrier_placement test-only
Ed25519 seed v1`. The key is for testing only and is not the key of the
Open Issue 9 triad. Ed25519 signatures are deterministic, so rerunning
`generate.py` gives the same bytes.

Both statements have the same iss and sub, their own cti, content type
`application/octet-stream`, an empty unprotected header, and one
citation in the protected header. The citation is
`{1: -16, 2: digest}`, the same shape as the digest references in the
triad. The digest is the SHA-256 of the text `SCITT reference example A`,
the artifact of the fixture.

The citation sits under header label `-70003`. That label is in the COSE
private-use range and stands in for `cpb-refs`, which has no assigned
label. It is not a proposal for a label.

- Case A, attached opaque payload: 251 bytes. The payload is 33 bytes
  that begin with `0xff`, so it is not a well-formed CBOR data item.
  The signature covers it.
- Case B, detached payload: 217 bytes. The payload element is nil. The
  signed bytes are not part of the case.

## What is worked out from the bytes and what is given

Worked out from the bytes: whether the signature verifies, whether a
citation is present in the protected header and in the unprotected
header, and whether the cited digest equals the artifact digest. A
signature counts as verified only if the protected header declares
EdDSA (-8). A citation counts only if the label holds a list of exactly
one map `{1: -16, 2: 32 bytes}`; anything else is reported as malformed.

Given with each case, as in the fixture: the selected carrier and the
payload state. Bytes alone do not say that a payload is opaque to a
verifier, or that a verifier does not hold a detached payload. In case A
the bytes are consistent with the given state (the payload is not CBOR).
In case B the checker is simply not handed the detached bytes.

## Expected results

| Field | Case A | Case B |
|---|---|---|
| `whole_statement_carriage` | INDETERMINATE | INDETERMINATE |
| `authenticated_selected_citation_match` | MATCHES | NOT_EVALUATED |
| `match_scope` | PROTECTED_HEADER_CITATION_ONLY | NONE |
| `protected_header_citation` | AUTHENTICATED | READ_BUT_UNAUTHENTICATED |
| `unprotected_citation` | ABSENT | ABSENT |

The two statements carry the same citation in the same place. In case A
the signature can be checked, so the citation is authenticated and its
match can be reported, limited to that citation. In case B the header
can be read but nothing in it is authenticated, so no match is reported.
In neither case can the verifier say what the payload carries.

## Reviewer control for case B

A verifier of case B cannot tell a genuine signature from 64 arbitrary
bytes. So that a reviewer can, `generator_disclosure` gives the detached
bytes that were signed. `check_placement.py` uses them in three checks
marked `control:`, after the case has been evaluated without them.

## Run

```sh
# from the repository root, with the virtual environment of the Quick Start
.venv/bin/python vectors/section_6_carrier_placement/generate.py /tmp/pair.json
cmp /tmp/pair.json vectors/section_6_carrier_placement/carrier_placement_pair.json

python3 -I vectors/section_6_carrier_placement/check_placement.py vectors/section_6_carrier_placement/carrier_placement_pair.json
```

`check_placement.py` ends with `45 of 45 checks pass`.

With the fixture file as a second argument, the checker also runs its
reporting rule over the eight classified cases of the fixture and
compares the 40 expected fields. It then ends with
`89 of 89 checks pass`.

## Not covered

- The other six cases of the fixture, including the hash envelope case
  and the cases where the payload is the selected carrier.
- Any statement with a citation in the payload or in both carriers.
- Receipts. Neither statement has one.
- Whether a profile should accept a statement whose carriage is
  indeterminate. That is a policy question for the profile.

Contributed by Tiago Pinto.
