# Cross-Profile Interop Checks (Isolated)

This directory contains standalone, stdlib-only (`python3 -I`) experimental checks for adjacent SCITT receipt/envelope profiles:

- `mmr_sha384_check.py`: standalone prototype testing 48-byte `COSE -43` SHA-384 node-length enforcement, 21-leaf inclusion/consistency proofs, and mixed 32-byte SHA-256 rejection using `0x00`/`0x01` domain-separated hashing (independent of `-01` MMR position-prefixed leaf indexing; related to CNSA 2.0 discussion on `draft-ietf-scitt-receipts-mmr-profile-02`).
- `jcs_rfc8785_check.py`: RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 digest verification and non-canonical key-order downgrade rejection (related to `draft-sirkkavaara-vaara-receipt-15` Section 5.2).

These modules are strictly non-normative and isolated from `draft-mih-scitt-common-layer-00` core verifiers (`py_cleanroom/` and `rust_verifier/`).
