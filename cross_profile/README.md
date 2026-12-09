# Cross-Profile Interop Checks (Isolated)

This directory contains standalone, stdlib-only (`python3 -I`) experimental checks for adjacent SCITT receipt/envelope profiles:

- `mmr_sha384_check.py`: 21-leaf `MMR_SHA384` (COSE algorithm `-43`, 48-byte digests) inclusion and consistency proofs, plus negative rejection of 32-byte SHA-256 node length mixing (related to CNSA 2.0 discussion on `draft-ietf-scitt-receipts-mmr-profile-02`).
- `jcs_rfc8785_check.py`: RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 digest verification and non-canonical key-order downgrade rejection (related to `draft-sirkkavaara-vaara-receipt-15` Section 5.2).

These modules are strictly non-normative and isolated from `draft-mih-scitt-common-layer-00` core verifiers (`py_cleanroom/` and `rust_verifier/`).
