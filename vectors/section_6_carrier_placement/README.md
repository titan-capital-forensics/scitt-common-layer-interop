# Signed carrier-placement vectors for Section 6

Signed Statements for Section 6 of draft-mih-scitt-common-layer-00
(where a reference is carried, and what a verifier can report). They
give signed bytes to the eight cases of the follow-up fixture that
Songbo Bu posted to the SCITT list on 7 December 2026.

The fixture works on classified inputs and says so. This directory adds
COSE_Sign1 bytes for each case, in two files:

- `carrier_placement_pair.json`: the two cases proposed as the first
  pair, `opaque_attached_payload_scoped_match` and
  `detached_signing_input_unavailable_header_read_only`.
- `carrier_placement_remaining.json`: the other six cases.

The fixture is `SCITT_Common_Layer_Section6_Followup.json`, SHA-256
`7b97a674a70e3979e6917b64cd24df1f6eb993aff41fc09afe021d4bd4001b41`,
attached to
https://mailarchive.ietf.org/arch/msg/scitt/xEam8Ya4MNWOxA5oEhFOcBD3MQA/ .
It is not copied here. The case ids and the expected fields are taken
from it unchanged.

## What is here

| File | Content |
|---|---|
| `generate.py` | Builds the pair with `cbor2` and `cryptography`, as pinned in `requirements.txt` |
| `carrier_placement_pair.json` | The two statements of the pair, what is given with each case, and the expected fields |
| `check_placement.py` | Independent check of the pair, standard library only: own CBOR reader, own Sig_structure, own Ed25519 |
| `generate_remaining.py` | Builds the other six statements, same libraries |
| `carrier_placement_remaining.json` | The six statements, same layout |
| `check_remaining.py` | Independent check of the six, standard library only; imports the reader, the Ed25519 code and the reporting rule of `check_placement.py` unchanged |

## Common to all eight statements

One Ed25519 key signs all of them. Its seed is the SHA-256 of the ASCII
label `scitt-common-layer-interop/section_6_carrier_placement test-only
Ed25519 seed v1`. The key is for testing only and is not the key of the
Open Issue 9 triad. Ed25519 signatures are deterministic, so rerunning
a generator gives the same bytes.

All statements have the same iss and sub and their own cti. A citation
is `{1: -16, 2: digest}`, the same shape as the digest references in
the triad. The cited artifact is the text `SCITT reference example A`
of the fixture. One case cites `SCITT reference example B` instead.

In a header, the citation sits under label `-70003`. That label is in
the COSE private-use range and stands in for `cpb-refs`, which has no
assigned label. It is not a proposal for a label. Each file gives the
label in `profile_for_these_cases.citation_header_label`.

## The pair

Both statements have content type `application/octet-stream`, an empty
unprotected header, and one citation in the protected header.

- Case A, attached opaque payload: 251 bytes. The payload is 33 bytes
  that begin with `0xff`, so it is not a well-formed CBOR data item.
  The signature covers it.
- Case B, detached payload: 217 bytes. The payload element is nil. The
  signed bytes are not part of the case.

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

## The remaining six

| | Case id | Selected carrier | Payload | Citation |
|---|---|---|---|---|
| C1 | `hash_envelope_preimage_unavailable_scoped_match` | protected header | digest of a preimage the verifier does not hold | protected header, artifact A |
| C2 | `opaque_attached_payload_scoped_mismatch` | protected header | the opaque payload of case A | protected header, artifact B |
| C3 | `selected_payload_unavailable` | payload | nil, detached bytes not held | none in the headers |
| C4 | `selected_payload_inspected_and_citation_absent` | payload | CBOR map without a citation | none |
| C5 | `unprotected_only_matches_bytes_but_is_not_used` | protected header | CBOR map without a citation | unprotected header only, artifact A |
| C6 | `protected_reference_and_inspected_payload_has_no_citation` | protected header | CBOR map without a citation | protected header, artifact A |

Sizes: 256, 251, 164, 225, 269 and 269 bytes.

C1 is a COSE Hash Envelope (RFC 9995): label 258 in the protected header
is -16, label 259 gives the content type of the preimage, label 3 is
absent, and the payload is the 32-byte SHA-256 of the preimage.

Two conventions are used only to give the fixture's payload states a
meaning in bytes. Neither is a proposal:

- A payload counts as inspected when the content type is
  `application/cbor` and the payload is a CBOR map.
- A citation in such a payload would sit under the text key `x-refs`.
  No draft defines that key. None of the attached payloads has it.

| Field | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---|---|---|---|---|
| `whole_statement_carriage` | INDETERMINATE | INDETERMINATE | INDETERMINATE | NONCONFORMING_MISSING_REQUIRED_CITATION | NONCONFORMING_MISSING_REQUIRED_CITATION | CONFORMING |
| `authenticated_selected_citation_match` | MATCHES | DOES_NOT_MATCH | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | MATCHES |
| `match_scope` | PROTECTED_HEADER_CITATION_ONLY | PROTECTED_HEADER_CITATION_ONLY | NONE | NONE | NONE | PROTECTED_HEADER_CITATION_ONLY |
| `protected_header_citation` | AUTHENTICATED | AUTHENTICATED | ABSENT | ABSENT | ABSENT | AUTHENTICATED |
| `unprotected_citation` | ABSENT | ABSENT | ABSENT | ABSENT | PRESENT_IGNORED_AND_REPORTED | ABSENT |

C6 is the only statement of the eight whose carriage can be called
conforming: the citation is authenticated in the selected carrier and
the other carrier has been inspected and has none. In C5 the citation
equals the artifact digest, but it sits outside the signature, so it is
reported and not used.

## What is worked out from the bytes and what is given

Worked out from the bytes: whether the signature verifies, whether a
citation is present in the protected header and in the unprotected
header, and whether the cited digest equals the artifact digest. A
signature counts as verified only if the protected header declares
EdDSA (-8). A citation counts only if the label holds a list of exactly
one map `{1: -16, 2: 32 bytes}`; anything else is reported as malformed.

Given with each case, as in the fixture: the selected carrier and the
payload state. Bytes alone do not say that a payload is opaque to a
verifier, or that a verifier does not hold a detached payload or a
preimage. The checkers compare the given payload state with what the
bytes show (nil, hash envelope, octet-stream that is not CBOR, CBOR map
without the key) and stop working out a case when they disagree. The
selected carrier is a choice of the profile and cannot be read from the
bytes; `check_remaining.py` holds the carrier of each case id.

## Reviewer controls

A verifier of a detached case cannot tell a genuine signature from 64
arbitrary bytes, and a verifier of the hash envelope case cannot tell
that the payload is the digest of anything. So that a reviewer can,
`generator_disclosure` in each file gives the detached bytes that were
signed, and in the second file also the preimage. The checkers use them
only in checks marked `control:`, after the case has been evaluated
without them. The detached bytes of C3 are a CBOR map that does carry a
citation of artifact A under `x-refs`: what the verifier of that case
could not see.

## Run

```sh
# from the repository root, with the virtual environment of the Quick Start
.venv/bin/python vectors/section_6_carrier_placement/generate.py /tmp/pair.json
cmp /tmp/pair.json vectors/section_6_carrier_placement/carrier_placement_pair.json
.venv/bin/python vectors/section_6_carrier_placement/generate_remaining.py /tmp/remaining.json
cmp /tmp/remaining.json vectors/section_6_carrier_placement/carrier_placement_remaining.json

python3 -I vectors/section_6_carrier_placement/check_placement.py vectors/section_6_carrier_placement/carrier_placement_pair.json
python3 -I vectors/section_6_carrier_placement/check_remaining.py vectors/section_6_carrier_placement/carrier_placement_remaining.json
```

`check_placement.py` ends with `45 of 45 checks pass`.
`check_remaining.py` ends with `96 of 96 checks pass`.

With the fixture file as a second argument, `check_placement.py` also
runs its reporting rule over the eight classified cases of the fixture
and ends with `89 of 89 checks pass`. `check_remaining.py` compares the
classified inputs and the expected fields of its six cases with what it
worked out from the bytes and ends with `110 of 110 checks pass`.

## Not covered

- A statement with a citation in an attached, inspected payload, or in
  both carriers. The fixture has no such case.
- Any hash algorithm other than SHA-256, in a citation or in the hash
  envelope.
- Receipts. No statement here has one.
- Whether a profile should accept a statement whose carriage is
  indeterminate. That is a policy question for the profile.

Contributed by Tiago Pinto.
