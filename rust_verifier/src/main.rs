#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead};
use std::path::Path;
use std::process::ExitCode;

use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::{Signature as EdSignature, SigningKey as EdSigningKey, Verifier, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::Deserialize;
use serde_json::json;

use scitt_common_layer_verifier::cbor::{parse_cbor_exact, CborValue};
use scitt_common_layer_verifier::cose::{
    map_get, open_sign1, sha256_bytes, sha256_hex, to_be_signed, ParsedSign1,
};

const ALG: i128 = 1;
const CONTENT_TYPE: i128 = 3;
const CWT_CLAIMS: i128 = 15;
const HASH_ENVELOPE_ALG: i128 = 258;
const HASH_ENVELOPE_PREIMAGE_CT: i128 = 259;
const HASH_ENVELOPE_LOCATION: i128 = 260;
const ISS: i128 = 1;
const SUB: i128 = 2;
const CTI: i128 = 7;
const EDDSA: i128 = -8;
const REF: i128 = -70001;
const SUPERSEDES_CTI: i128 = 12;
const RECEIPT_LABEL: i128 = 394;
const SHA256_COSE_ALG: i128 = -16;

#[derive(Debug, Deserialize)]
struct Manifest {
    statements: BTreeMap<String, StatementSpec>,
    references: Vec<ReferenceSpec>,
}

#[derive(Debug, Deserialize)]
struct StatementSpec {
    public_key: String,
    iss: String,
    sub: String,
    sha256_to_be_signed: String,
    sha256_cose_sign1: String,
    size_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct ReferenceSpec {
    from: String,
    location: String,
    to: String,
    digest_algorithm: String,
    covers: String,
    covered_bytes: String,
    digest: String,
}

fn read_hex_file(path: &Path) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cleaned: String = text.split_whitespace().collect();
    hex::decode(cleaned).map_err(|e| format!("{}: {e}", path.display()))
}

fn cmd_verify(pkg_dir: &Path, strict: bool) -> ExitCode {
    let mut failed = 0usize;
    let mut check = |ok: bool, msg: &str| {
        if ok {
            println!("OK   {msg}");
        } else {
            println!("FAIL {msg}");
            failed += 1;
        }
    };

    let manifest_raw = match fs::read_to_string(pkg_dir.join("references.json")) {
        Ok(s) => s,
        Err(e) => {
            println!("FAIL references.json: {e}");
            return ExitCode::from(1);
        }
    };
    let doc: Manifest = match serde_json::from_str(&manifest_raw) {
        Ok(m) => m,
        Err(e) => {
            println!("FAIL references.json parse: {e}");
            return ExitCode::from(1);
        }
    };

    let mut disk_files: BTreeSet<String> = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(pkg_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".cose.hex") {
                disk_files.insert(name);
            }
        }
    }
    let listed_files: BTreeSet<String> = doc.statements.keys().cloned().collect();
    check(
        disk_files == listed_files,
        &format!("statement files match references.json ({} files)", listed_files.len()),
    );

    let mut parsed: BTreeMap<String, ParsedSign1> = BTreeMap::new();
    let mut tbs_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut keys: BTreeMap<String, EdVerifyingKey> = BTreeMap::new();

    for (name, want) in &doc.statements {
        let raw = match read_hex_file(&pkg_dir.join(name)) {
            Ok(b) => b,
            Err(e) => {
                check(false, &e);
                continue;
            }
        };
        let sign1 = match open_sign1(&raw, strict) {
            Ok(s) => s,
            Err(e) => {
                check(false, &format!("{name}: malformed COSE_Sign1: {e}"));
                continue;
            }
        };
        let Some(pl_bytes) = sign1.payload.as_deref() else {
            check(false, &format!("{name}: detached payload (nil) without detached bytes"));
            continue;
        };
        let tbs = to_be_signed(&sign1.protected, pl_bytes, b"");
        let pem = match fs::read_to_string(pkg_dir.join(&want.public_key)) {
            Ok(p) => p,
            Err(e) => {
                check(false, &format!("{name}: public key read error: {e}"));
                continue;
            }
        };
        let vk = match EdVerifyingKey::from_public_key_pem(&pem) {
            Ok(k) => k,
            Err(e) => {
                check(false, &format!("{name}: public key parse error: {e}"));
                continue;
            }
        };
        let alg_ok = matches!(map_get(&sign1.protected_map, ALG), Some(CborValue::Nint(EDDSA)));
        check(
            sign1.tagged && alg_ok,
            &format!("{name}: Rust clean-room CBOR COSE_Sign1, tag 18, alg -8 (EdDSA)"),
        );
        check(
            want.size_bytes == raw.len(),
            &format!("{name}: size_bytes {} == {}", want.size_bytes, raw.len()),
        );
        let sig_ok = EdSignature::from_slice(&sign1.signature)
            .map(|sig| vk.verify(&tbs, &sig).is_ok())
            .unwrap_or(false);
        check(sig_ok, &format!("{name}: Ed25519 signature verifies"));
        check(
            sha256_hex(&tbs) == want.sha256_to_be_signed,
            &format!("{name}: ToBeSigned SHA-256 = {}", sha256_hex(&tbs)),
        );
        check(
            sha256_hex(&raw) == want.sha256_cose_sign1,
            &format!("{name}: whole COSE_Sign1 SHA-256 = {}", sha256_hex(&raw)),
        );
        let claims_ok = match map_get(&sign1.protected_map, CWT_CLAIMS) {
            Some(CborValue::Map(m)) => {
                let iss_ok = matches!(map_get(m, ISS), Some(CborValue::Tstr(s)) if s == &want.iss);
                let sub_ok = matches!(map_get(m, SUB), Some(CborValue::Tstr(s)) if s == &want.sub);
                iss_ok && sub_ok
            }
            _ => false,
        };
        check(claims_ok, &format!("{name}: iss/sub match manifest"));
        let splice_ok = sign1.raw_splice_0xa0().map(|b| b == raw).unwrap_or(false);
        let canon_ok = sign1.canonical_reencode_0xa0().map(|b| b == raw).unwrap_or(false);
        check(
            splice_ok && canon_ok,
            &format!("{name}: raw_splice_0xa0 == canonical_reencode_0xa0 == registered bytes"),
        );

        parsed.insert(name.clone(), sign1);
        tbs_map.insert(name.clone(), tbs);
        keys.insert(name.clone(), vk);
    }

    let mut carried: BTreeMap<(String, usize), Vec<CborValue>> = BTreeMap::new();
    for (name, s) in &parsed {
        if let Some(ref_val) = map_get(&s.protected_map, REF) {
            let CborValue::Array(entries) = ref_val else {
                check(false, &format!("{name}: REF label {REF} is not an array"));
                continue;
            };
            for (idx, entry) in entries.iter().enumerate() {
                if let CborValue::Array(parts) = entry {
                    carried.insert((name.clone(), idx), parts.clone());
                } else {
                    check(
                        false,
                        &format!("{name}: REF entry {idx} is not an array"),
                    );
                }
            }
        }
    }

    let prefix = format!("protected header, label {REF}, entry ");
    let mut by_slot: BTreeMap<(String, usize), (usize, &ReferenceSpec)> = BTreeMap::new();
    for (n, r) in doc.references.iter().enumerate() {
        let idx = r
            .location
            .strip_prefix(&prefix)
            .and_then(|s| s.parse::<usize>().ok());
        check(idx.is_some(), &format!("reference {n}: valid location"));
        if let Some(i) = idx {
            let slot = (r.from.clone(), i);
            if let std::collections::btree_map::Entry::Vacant(e) = by_slot.entry(slot) {
                e.insert((n, r));
            } else {
                check(false, &format!("reference {n}: duplicate slot"));
            }
        }
    }
    check(
        carried.keys().collect::<BTreeSet<_>>() == by_slot.keys().collect::<BTreeSet<_>>(),
        "carried protected-header references match manifest slots 1:1",
    );

    for ((src, idx), (n, r)) in &by_slot {
        let Some(parts) = carried.get(&(src.clone(), *idx)) else {
            continue;
        };
        if parts.len() != 3 {
            check(false, &format!("reference {n}: expected 3-element array"));
            continue;
        }
        let alg_ok = matches!(parts[0], CborValue::Nint(-16))
            && r.digest_algorithm == "SHA-256 (COSE algorithm -16)";
        let cov_ok = matches!(&parts[1], CborValue::Tstr(s) if s == &r.covers);
        let dig_bytes = match &parts[2] {
            CborValue::Bstr(b) => b.clone(),
            _ => Vec::new(),
        };
        let hex_ok = hex::decode(&r.digest).map(|b| b == dig_bytes).unwrap_or(false);
        check(
            alg_ok && cov_ok && hex_ok && !r.covered_bytes.is_empty(),
            &format!("reference {n}: signed protected-header entry matches manifest"),
        );
        if let Some(dst_tbs) = tbs_map.get(&r.to) {
            let target_bytes = if r.covers == "ToBeSigned" {
                dst_tbs.as_slice()
            } else {
                parsed[&r.to].raw_bytes.as_slice()
            };
            check(
                sha256_bytes(target_bytes) == dig_bytes,
                &format!("reference {n}: {src} -> {} digest matches", r.to),
            );
        } else {
            check(false, &format!("reference {n}: missing target {}", r.to));
        }
    }

    if let (Some(sa), Some(sb)) = (
        parsed.get("01-original.cose.hex"),
        parsed.get("03-correction.cose.hex"),
    ) {
        check(
            sha256_bytes(&tbs_map["01-original.cose.hex"]) != sha256_bytes(&tbs_map["03-correction.cose.hex"]),
            "01-original and 03-correction have distinct ToBeSigned digests",
        );
        let base_0xa0 = sha256_hex(&sa.raw_splice_0xa0().unwrap());
        let mut mutated = vec![0xd2, 0x84];
        scitt_common_layer_verifier::cbor::encode_bstr(&sa.protected, &mut mutated);
        mutated.extend_from_slice(&[0xa1, 0x3a, 0x00, 0x01, 0x11, 0x71, 0x62, 0x6f, 0x6b]);
        scitt_common_layer_verifier::cbor::encode_bstr(sa.payload.as_deref().unwrap_or(&[]), &mut mutated);
        scitt_common_layer_verifier::cbor::encode_bstr(&sa.signature, &mut mutated);
        let mp = open_sign1(&mutated, strict).unwrap();
        let mtbs = to_be_signed(&mp.protected, mp.payload.as_deref().unwrap_or(&[]), b"");
        let sig_ok = EdSignature::from_slice(&mp.signature)
            .map(|sig| keys["01-original.cose.hex"].verify(&mtbs, &sig).is_ok())
            .unwrap_or(false);
        check(
            sig_ok
                && sha256_hex(&mp.raw_splice_0xa0().unwrap()) == base_0xa0
                && sha256_hex(&mp.canonical_reencode_0xa0().unwrap()) == base_0xa0,
            "01-original unprotected mutation preserves signature and 0xa0 digest",
        );
        let _ = sb;
    }

    println!(
        "{}: {} check(s) failed",
        if failed == 0 { "ALL OK" } else { "FAILED" },
        failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn map_get_text<'a>(pairs: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    for (k, v) in pairs {
        if let CborValue::Tstr(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct TriadFile {
    test_only_key: TriadKey,
    shared_cti_hex: String,
    s3_cti_hex: String,
    receipt_placeholder_ascii: String,
    statements_hex: BTreeMap<String, String>,
    s3_references: TriadRefs,
    pools: BTreeMap<String, Vec<String>>,
    expected_selection: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Deserialize)]
struct TriadKey {
    seed_label_ascii: String,
    seed_hex: String,
    public_key_raw_hex: String,
    public_key_pem: String,
}

#[derive(Debug, Deserialize)]
struct TriadRefs {
    supersedes_cti_hex: String,
    x_supersedes_tbs_sha256_hex: String,
    x_supersedes_as_registered_sha256_hex: String,
}

fn verify_triad_file(triad_path: &Path, strict: bool) -> (usize, Vec<String>) {
    let mut failed = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut check = |ok: bool, text: String| {
        lines.push(format!("{}{}", if ok { "OK   " } else { "FAIL " }, text));
        if !ok {
            failed += 1;
        }
    };

    let raw_bytes = match fs::read(triad_path) {
        Ok(b) => b,
        Err(e) => {
            check(false, format!("read {}: {e}", triad_path.display()));
            return (failed, lines);
        }
    };
    let doc: TriadFile = match serde_json::from_slice(&raw_bytes) {
        Ok(d) => d,
        Err(e) => {
            check(false, format!("parse JSON {}: {e}", triad_path.display()));
            return (failed, lines);
        }
    };

    let expected_seed_hex = sha256_hex(doc.test_only_key.seed_label_ascii.as_bytes());
    check(
        doc.test_only_key.seed_hex == expected_seed_hex,
        "seed_hex matches SHA-256 of seed_label_ascii".into(),
    );

    let mut vk_opt: Option<EdVerifyingKey> = None;
    if let Ok(seed_bytes) = hex::decode(&doc.test_only_key.seed_hex) {
        if let Ok(seed_arr) = <[u8; 32]>::try_from(seed_bytes.as_slice()) {
            let sk = EdSigningKey::from_bytes(&seed_arr);
            let derived_raw = hex::encode(sk.verifying_key().as_bytes());
            check(
                derived_raw == doc.test_only_key.public_key_raw_hex,
                "public_key_raw_hex derived from seed".into(),
            );
        } else {
            check(false, "seed_hex is not 32 bytes".into());
        }
    } else {
        check(false, "seed_hex invalid hex".into());
    }

    match EdVerifyingKey::from_public_key_pem(&doc.test_only_key.public_key_pem) {
        Ok(vk) => {
            check(
                hex::encode(vk.as_bytes()) == doc.test_only_key.public_key_raw_hex,
                "public_key_pem matches public_key_raw_hex".into(),
            );
            vk_opt = Some(vk);
        }
        Err(e) => check(false, format!("public_key_pem invalid: {e}")),
    }

    let order = ["s1", "s2", "s3", "s1_transparent"];
    check(
        doc.statements_hex.len() == order.len()
            && order.iter().all(|name| doc.statements_hex.contains_key(*name)),
        "statements_hex has exact keys s1, s2, s3, s1_transparent".into(),
    );
    check(
        !doc.shared_cti_hex.is_empty()
            && !doc.s3_cti_hex.is_empty()
            && doc.s3_cti_hex != doc.shared_cti_hex,
        "s3 cti differs from shared cti".into(),
    );
    let mut parsed: BTreeMap<String, ParsedSign1> = BTreeMap::new();
    let mut payload_maps: BTreeMap<String, Vec<(CborValue, CborValue)>> = BTreeMap::new();
    let mut unprotected_maps: BTreeMap<String, Vec<(CborValue, CborValue)>> = BTreeMap::new();
    let mut ctis: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut tbs_hexes: BTreeMap<String, String> = BTreeMap::new();
    let mut as_reg_hexes: BTreeMap<String, String> = BTreeMap::new();
    let mut whole_hexes: BTreeMap<String, String> = BTreeMap::new();
    let mut iss_set: BTreeSet<String> = BTreeSet::new();
    let mut sub_set: BTreeSet<String> = BTreeSet::new();
    let mut iss_count = 0usize;
    let mut sub_count = 0usize;

    for name in order {
        let Some(hx) = doc.statements_hex.get(name) else {
            check(false, format!("missing statement {name}"));
            continue;
        };
        let raw = match hex::decode(hx.trim()) {
            Ok(b) => b,
            Err(e) => {
                check(false, format!("{name} invalid hex: {e}"));
                continue;
            }
        };
        let s = match open_sign1(&raw, strict) {
            Ok(p) => p,
            Err(e) => {
                check(false, format!("{name} open_sign1 failed: {e}"));
                continue;
            }
        };
        check(s.tagged, format!("{name} is CBOR tag 18"));
        let Some(pl) = s.payload.as_deref() else {
            check(false, format!("{name} missing embedded payload"));
            continue;
        };
        match parse_cbor_exact(pl, strict) {
            Ok(pl_item) => {
                if let CborValue::Map(m) = pl_item.value {
                    payload_maps.insert(name.to_string(), m);
                    check(true, format!("{name} payload is strict CBOR map"));
                } else {
                    check(false, format!("{name} payload is not a CBOR map"));
                }
            }
            Err(e) => check(false, format!("{name} payload strict CBOR failed: {e}")),
        }
        let (u_start, u_end) = s.unprotected_span;
        match parse_cbor_exact(&s.raw_bytes[u_start..u_end], strict) {
            Ok(u_item) => {
                if let CborValue::Map(m) = u_item.value {
                    unprotected_maps.insert(name.to_string(), m);
                } else {
                    check(false, format!("{name} unprotected header is not a map"));
                }
            }
            Err(e) => check(false, format!("{name} unprotected strict CBOR failed: {e}")),
        }

        let alg_ok = matches!(map_get(&s.protected_map, ALG), Some(CborValue::Nint(n)) if *n == EDDSA);
        check(alg_ok, format!("{name} protected alg == -8 (EdDSA)"));
        let ct_ok = matches!(
            map_get(&s.protected_map, CONTENT_TYPE),
            Some(CborValue::Tstr(t)) if t == "application/scitt-tmif-provenance+cbor"
        );
        check(ct_ok, format!("{name} content_type matches TMIF provenance"));

        if let Some(CborValue::Map(cwt)) = map_get(&s.protected_map, CWT_CLAIMS) {
            if let Some(CborValue::Tstr(iss)) = map_get(cwt, ISS) {
                iss_set.insert(iss.clone());
                iss_count += 1;
            }
            if let Some(CborValue::Tstr(sub)) = map_get(cwt, SUB) {
                sub_set.insert(sub.clone());
                sub_count += 1;
            }
            if let Some(CborValue::Bstr(cti)) = map_get(cwt, CTI) {
                let exp_cti = if name == "s3" {
                    &doc.s3_cti_hex
                } else {
                    &doc.shared_cti_hex
                };
                check(
                    hex::encode(cti) == *exp_cti,
                    format!("{name} cti matches expected hex"),
                );
                ctis.insert(name.to_string(), cti.clone());
            } else {
                check(false, format!("{name} missing bstr cti (7)"));
            }
        } else {
            check(false, format!("{name} missing CWT_CLAIMS (15) map"));
        }

        let tbs = to_be_signed(&s.protected, pl, b"");
        if let Some(vk) = vk_opt {
            let sig_ok = EdSignature::from_slice(&s.signature)
                .map(|sig| vk.verify(&tbs, &sig).is_ok())
                .unwrap_or(false);
            check(sig_ok, format!("{name} Ed25519 signature valid"));
        }
        let splice = s.raw_splice_0xa0().unwrap_or_default();
        let canon = s.canonical_reencode_0xa0().unwrap_or_default();
        check(
            !splice.is_empty() && splice == canon,
            format!("{name} raw_splice_0xa0 == canonical_reencode_0xa0"),
        );
        tbs_hexes.insert(name.to_string(), sha256_hex(&tbs));
        as_reg_hexes.insert(name.to_string(), sha256_hex(&splice));
        whole_hexes.insert(name.to_string(), sha256_hex(&raw));
        parsed.insert(name.to_string(), s);
    }

    check(
        iss_count == 4 && iss_set.len() == 1,
        "all 4 statements share identical iss".into(),
    );
    check(
        sub_count == 4 && sub_set.len() == 1,
        "all 4 statements share identical sub".into(),
    );
    if let (Some(c1), Some(c2), Some(c3)) = (ctis.get("s1"), ctis.get("s2"), ctis.get("s3")) {
        check(
            c1 == c2 && c3 != c1,
            "s1 and s2 share verified cti while s3 cti is distinct".into(),
        );
    }

    if parsed.len() == 4 {
        let s1 = &parsed["s1"];
        let s2 = &parsed["s2"];
        let s1t = &parsed["s1_transparent"];
        check(
            s1.protected == s2.protected,
            "s1 and s2 share identical protected bytes".into(),
        );
        check(s1.payload != s2.payload, "s1 and s2 payloads differ".into());
        let empty_u = |name: &str| unprotected_maps.get(name).map(|m| m.is_empty()).unwrap_or(false);
        check(
            empty_u("s1") && empty_u("s2") && empty_u("s3"),
            "s1, s2, s3 unprotected headers are empty".into(),
        );
        check(
            s1t.protected == s1.protected
                && s1t.payload == s1.payload
                && s1t.signature == s1.signature,
            "s1_transparent preserves s1 protected, payload, and signature".into(),
        );
        let rcpt_ok = unprotected_maps
            .get("s1_transparent")
            .map(|u1t| {
                u1t.len() == 1
                    && matches!(
                        map_get(u1t, RECEIPT_LABEL),
                        Some(CborValue::Array(arr)) if arr.len() == 1 && matches!(&arr[0], CborValue::Bstr(b) if b == doc.receipt_placeholder_ascii.as_bytes())
                    )
            })
            .unwrap_or(false);
        check(
            rcpt_ok,
            "s1_transparent unprotected header holds placeholder receipt under label 394 only".into(),
        );
        check(
            whole_hexes["s1"] != whole_hexes["s1_transparent"],
            "envelope digest changes after receipt attachment".into(),
        );
        check(
            as_reg_hexes["s1"] == as_reg_hexes["s1_transparent"],
            "as-registered 0xa0 splice digest survives receipt attachment".into(),
        );
        check(
            tbs_hexes["s1"] == tbs_hexes["s1_transparent"],
            "ToBeSigned digest survives receipt attachment".into(),
        );

        let Some(s3_pl) = payload_maps.get("s3") else {
            check(false, "s3 payload map unavailable for reference checks".into());
            return (failed, lines);
        };
        let sup_cti = match map_get(s3_pl, SUPERSEDES_CTI) {
            Some(CborValue::Bstr(b)) => b.clone(),
            _ => Vec::new(),
        };
        check(
            !sup_cti.is_empty()
                && hex::encode(&sup_cti) == doc.s3_references.supersedes_cti_hex
                && ctis.get("s1") == Some(&sup_cti)
                && ctis.get("s2") == Some(&sup_cti),
            "s3 supersedes-cti (12) matches s3_references and verified s1/s2 shared cti".into(),
        );

        let extract_digest = |key: &str| -> String {
            if let Some(CborValue::Map(m)) = map_get_text(s3_pl, key) {
                let alg_ok = matches!(map_get(m, 1), Some(CborValue::Nint(n)) if *n == SHA256_COSE_ALG);
                if alg_ok {
                    if let Some(CborValue::Bstr(b)) = map_get(m, 2) {
                        return hex::encode(b);
                    }
                }
            }
            String::new()
        };
        let x_tbs_hex = extract_digest("x-supersedes-tbs");
        let x_reg_hex = extract_digest("x-supersedes-as-registered");
        check(
            !x_tbs_hex.is_empty()
                && x_tbs_hex == doc.s3_references.x_supersedes_tbs_sha256_hex
                && x_tbs_hex == tbs_hexes["s1"],
            "s3 x-supersedes-tbs matches s1 ToBeSigned SHA-256".into(),
        );
        check(
            !x_reg_hex.is_empty()
                && x_reg_hex == doc.s3_references.x_supersedes_as_registered_sha256_hex
                && x_reg_hex == as_reg_hexes["s1"],
            "s3 x-supersedes-as-registered matches s1 as-registered SHA-256".into(),
        );

        let expected_pools: [(&str, [&str; 3]); 2] = [
            ("A_registered", ["s1", "s2", "s3"]),
            ("B_after_receipt", ["s1_transparent", "s2", "s3"]),
        ];
        let pools_exact = doc.pools.len() == expected_pools.len()
            && expected_pools.iter().all(|(pname, members)| {
                doc.pools
                    .get(*pname)
                    .map(|m| m.len() == members.len() && m.iter().zip(members.iter()).all(|(a, b)| a == b))
                    .unwrap_or(false)
            });
        check(
            pools_exact,
            "pools defines exact documented A_registered and B_after_receipt memberships".into(),
        );

        for (pool_name, members) in expected_pools {
            let sel_cti: Vec<String> = members
                .iter()
                .filter(|m| ctis.get(**m).map(|c| *c == sup_cti).unwrap_or(false))
                .map(|m| (*m).to_string())
                .collect();
            let sel_tbs: Vec<String> = members
                .iter()
                .filter(|m| tbs_hexes.get(**m).map(|h| *h == x_tbs_hex).unwrap_or(false))
                .map(|m| (*m).to_string())
                .collect();
            let sel_reg: Vec<String> = members
                .iter()
                .filter(|m| as_reg_hexes.get(**m).map(|h| *h == x_reg_hex).unwrap_or(false))
                .map(|m| (*m).to_string())
                .collect();
            let sel_env: Vec<String> = members
                .iter()
                .filter(|m| whole_hexes.get(**m).map(|h| *h == x_reg_hex).unwrap_or(false))
                .map(|m| (*m).to_string())
                .collect();
            check(
                doc.expected_selection.get("cti").and_then(|p| p.get(pool_name)) == Some(&sel_cti),
                format!("pool {pool_name} cti selection matches expected"),
            );
            check(
                doc.expected_selection.get("tbs").and_then(|p| p.get(pool_name)) == Some(&sel_tbs),
                format!("pool {pool_name} tbs selection matches expected"),
            );
            check(
                doc.expected_selection.get("as_registered").and_then(|p| p.get(pool_name)) == Some(&sel_reg),
                format!("pool {pool_name} as_registered selection matches expected"),
            );
            check(
                doc.expected_selection.get("envelope_bytes_held").and_then(|p| p.get(pool_name)) == Some(&sel_env),
                format!("pool {pool_name} envelope_bytes_held selection matches expected"),
            );
        }
    }

    (failed, lines)
}

fn cmd_verify_triad(triad_path: &Path, strict: bool) -> ExitCode {
    let (failed, lines) = verify_triad_file(triad_path, strict);
    for line in &lines {
        println!("{line}");
    }
    println!(
        "{}: {failed} check(s) failed ({} checks)",
        if failed == 0 { "ALL OK" } else { "FAILED" },
        lines.len()
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[derive(Debug, Deserialize)]
struct PlacementFile {
    test_only_key: TriadKey,
    cited_artifact_utf8: String,
    cited_artifact_sha256_hex: String,
    other_artifact_utf8: Option<String>,
    other_artifact_sha256_hex: Option<String>,
    profile_for_these_cases: PlacementProfile,
    generator_disclosure: PlacementDisclosure,
    cases: Vec<PlacementCase>,
}

#[derive(Debug, Deserialize)]
struct PlacementProfile {
    citation_header_label: i128,
    selected_carrier: Option<String>,
    exclusive_carriage: bool,
    #[serde(default)]
    deterministic_cbor_payloads: Option<bool>,
    inspectable_content_type: Option<String>,
    payload_citation_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PlacementDisclosure {
    detached_payload_hex: String,
    detached_payload_sha256_hex: String,
    hash_envelope_preimage_hex: Option<String>,
    hash_envelope_preimage_sha256_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PlacementCase {
    id: String,
    statement_hex: String,
    given: BTreeMap<String, String>,
    expected: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlacementVectorSet {
    Pair,
    Remaining,
    ExclusiveFollowup,
}

const PAIR_PLACEMENT_SPECS: [(&str, &str, &str); 2] = [
    ("opaque_attached_payload_scoped_match", "protected_header", "attached_opaque"),
    (
        "detached_signing_input_unavailable_header_read_only",
        "protected_header",
        "detached_signing_input_unavailable",
    ),
];

const REMAINING_PLACEMENT_SPECS: [(&str, &str, &str); 6] = [
    (
        "hash_envelope_preimage_unavailable_scoped_match",
        "protected_header",
        "hash_payload_with_preimage_unavailable",
    ),
    ("opaque_attached_payload_scoped_mismatch", "protected_header", "attached_opaque"),
    ("selected_payload_unavailable", "payload", "detached_signing_input_unavailable"),
    ("selected_payload_inspected_and_citation_absent", "payload", "inspected_no_citation"),
    ("unprotected_only_matches_bytes_but_is_not_used", "protected_header", "inspected_no_citation"),
    (
        "protected_reference_and_inspected_payload_has_no_citation",
        "protected_header",
        "inspected_no_citation",
    ),
];

const EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS: [(&str, &str, &str); 6] = [
    (
        "selected_payload_inspected_and_citation_matches",
        "payload",
        "inspected_with_citation",
    ),
    (
        "dual_carrier_same_citation_under_exclusive_carriage",
        "protected_header",
        "inspected_with_citation",
    ),
    (
        "selected_payload_match_with_tampered_unprotected_header",
        "payload",
        "inspected_with_citation",
    ),
    (
        "dual_carrier_conflicting_citations_under_exclusive_carriage",
        "protected_header",
        "inspected_with_citation",
    ),
    (
        "noncanonical_cbor_carrier_rejected_strict",
        "payload",
        "noncanonical_cbor_rejected",
    ),
    (
        "section13_protected_ref_visible_payload_withheld",
        "protected_header",
        "detached_signing_input_unavailable",
    ),
];

fn map_get_tstr<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    for (k, v) in map {
        if let CborValue::Tstr(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

fn extract_single_sha256_citation_opt(val_opt: Option<&CborValue>) -> (&'static str, Option<Vec<u8>>) {
    let Some(val) = val_opt else {
        return ("ABSENT", None);
    };
    let CborValue::Array(items) = val else {
        return ("MALFORMED", None);
    };
    if items.len() != 1 {
        return ("MALFORMED", None);
    }
    let CborValue::Map(entry) = &items[0] else {
        return ("MALFORMED", None);
    };
    if entry.len() != 2 {
        return ("MALFORMED", None);
    }
    let alg_ok = matches!(map_get(entry, 1), Some(CborValue::Nint(n)) if *n == SHA256_COSE_ALG);
    let dig = match map_get(entry, 2) {
        Some(CborValue::Bstr(b)) if b.len() == 32 => Some(b.clone()),
        _ => None,
    };
    if alg_ok {
        if let Some(d) = dig {
            return ("ONE", Some(d));
        }
    }
    ("MALFORMED", None)
}

fn extract_single_sha256_citation(
    header_map: &[(CborValue, CborValue)],
    label: i128,
) -> (&'static str, Option<Vec<u8>>) {
    extract_single_sha256_citation_opt(map_get(header_map, label))
}

fn extract_single_sha256_citation_tstr(
    payload_map: &[(CborValue, CborValue)],
    key: &str,
) -> (&'static str, Option<Vec<u8>>) {
    extract_single_sha256_citation_opt(map_get_tstr(payload_map, key))
}

fn classify_section6_payload(
    protected_map: &[(CborValue, CborValue)],
    unprotected_map: &[(CborValue, CborValue)],
    payload: Option<&[u8]>,
    inspectable_ct: Option<&str>,
    payload_citation_key: Option<&str>,
    strict: bool,
) -> &'static str {
    for forbidden_unprot in [
        CONTENT_TYPE,
        HASH_ENVELOPE_ALG,
        HASH_ENVELOPE_PREIMAGE_CT,
        HASH_ENVELOPE_LOCATION,
    ] {
        if map_get(unprotected_map, forbidden_unprot).is_some() {
            return "not_covered";
        }
    }

    let hash_alg_opt = map_get(protected_map, HASH_ENVELOPE_ALG);
    let Some(pl) = payload else {
        return if hash_alg_opt.is_some() {
            "not_covered"
        } else {
            "detached_signing_input_unavailable"
        };
    };

    if let Some(val_258) = hash_alg_opt {
        let alg_ok = matches!(val_258, CborValue::Nint(n) if *n == SHA256_COSE_ALG);
        let no_ct = map_get(protected_map, CONTENT_TYPE).is_none();
        let preimage_ct_ok = match map_get(protected_map, HASH_ENVELOPE_PREIMAGE_CT) {
            Some(CborValue::Tstr(s)) => !s.is_empty(),
            Some(CborValue::Uint(_)) => true,
            _ => false,
        };
        let location_ok = match map_get(protected_map, HASH_ENVELOPE_LOCATION) {
            None | Some(CborValue::Tstr(_)) => true,
            Some(_) => false,
        };
        return if alg_ok && pl.len() == 32 && no_ct && preimage_ct_ok && location_ok {
            "hash_payload_with_preimage_unavailable"
        } else {
            "not_covered"
        };
    }

    let ct_opt = match map_get(protected_map, CONTENT_TYPE) {
        Some(CborValue::Tstr(t)) => Some(t.as_str()),
        _ => None,
    };

    if let (Some(ct), Some(ict)) = (ct_opt, inspectable_ct) {
        if ct == ict {
            return match parse_cbor_exact(pl, strict) {
                Ok(item) => match item.value {
                    CborValue::Map(m) => {
                        if let Some(pck) = payload_citation_key {
                            if map_get_tstr(&m, pck).is_some() {
                                return "inspected_with_citation";
                            }
                        }
                        "inspected_no_citation"
                    }
                    _ => "not_covered",
                },
                Err(_) => "not_covered",
            };
        }
    }

    if ct_opt == Some("application/octet-stream") {
        if !pl.is_empty() && parse_cbor_exact(pl, false).is_err() {
            return "attached_opaque";
        }
        return "not_covered";
    }

    "not_covered"
}

#[allow(clippy::too_many_arguments)]
fn report_section6_carrier(
    selected_carrier: &str,
    payload_state: &str,
    sig_verified: bool,
    prot_state: &str,
    prot_digest: Option<&[u8]>,
    unprot_present: bool,
    target_digest: &[u8],
    payload_citation_state: &str,
    payload_digest: Option<&[u8]>,
    exclusive_carriage: bool,
) -> BTreeMap<String, String> {
    let unprot_status = if unprot_present {
        "PRESENT_IGNORED_AND_REPORTED"
    } else {
        "ABSENT"
    };
    let prot_status = match prot_state {
        "ABSENT" => "ABSENT",
        "ONE" => {
            if sig_verified {
                "AUTHENTICATED"
            } else {
                "READ_BUT_UNAUTHENTICATED"
            }
        }
        _ => "MALFORMED",
    };

    let (auth_match, scope) =
        if selected_carrier == "protected_header" && prot_state == "ONE" && sig_verified {
            let matched = prot_digest == Some(target_digest);
            (
                if matched { "MATCHES" } else { "DOES_NOT_MATCH" },
                "PROTECTED_HEADER_CITATION_ONLY",
            )
        } else if selected_carrier == "payload"
            && payload_state == "inspected_with_citation"
            && payload_citation_state == "ONE"
            && sig_verified
        {
            let matched = payload_digest == Some(target_digest);
            (
                if matched { "MATCHES" } else { "DOES_NOT_MATCH" },
                "PAYLOAD_CITATION_ONLY",
            )
        } else {
            ("NOT_EVALUATED", "NONE")
        };

    let is_unobservable = matches!(
        payload_state,
        "attached_opaque"
            | "hash_payload_with_preimage_unavailable"
            | "detached_signing_input_unavailable"
    );

    let carriage = match selected_carrier {
        "protected_header" => match prot_state {
            "ABSENT" => "NONCONFORMING_MISSING_REQUIRED_CITATION",
            "ONE" => {
                if payload_state == "inspected_no_citation" && sig_verified {
                    "CONFORMING"
                } else if payload_state == "inspected_with_citation" && sig_verified {
                    if exclusive_carriage {
                        if payload_citation_state == "ONE"
                            && prot_digest.is_some()
                            && prot_digest == payload_digest
                        {
                            "NONCONFORMING_DUPLICATE_CARRIAGE"
                        } else {
                            "NONCONFORMING_CONFLICTING_CARRIAGE"
                        }
                    } else {
                        "CONFORMING"
                    }
                } else if is_unobservable {
                    "INDETERMINATE"
                } else {
                    "INVALID"
                }
            }
            _ => "MALFORMED",
        },
        "payload" => {
            if payload_state == "inspected_no_citation" {
                "NONCONFORMING_MISSING_REQUIRED_CITATION"
            } else if payload_state == "inspected_with_citation"
                && payload_citation_state == "ONE"
                && sig_verified
            {
                match prot_state {
                    "ABSENT" => "CONFORMING",
                    "ONE" => {
                        if exclusive_carriage {
                            if prot_digest.is_some() && prot_digest == payload_digest {
                                "NONCONFORMING_DUPLICATE_CARRIAGE"
                            } else {
                                "NONCONFORMING_CONFLICTING_CARRIAGE"
                            }
                        } else {
                            "CONFORMING"
                        }
                    }
                    _ => "MALFORMED",
                }
            } else if is_unobservable {
                "INDETERMINATE"
            } else {
                "INVALID"
            }
        }
        _ => "INVALID",
    };

    let mut out = BTreeMap::new();
    out.insert("whole_statement_carriage".into(), carriage.into());
    out.insert("authenticated_selected_citation_match".into(), auth_match.into());
    out.insert("match_scope".into(), scope.into());
    out.insert("protected_header_citation".into(), prot_status.into());
    out.insert("unprotected_citation".into(), unprot_status.into());
    out
}

fn ed_verify_strict(vk: &EdVerifyingKey, msg: &[u8], sig_bytes: &[u8]) -> bool {
    EdSignature::from_slice(sig_bytes)
        .map(|sig| vk.verify_strict(msg, &sig).is_ok())
        .unwrap_or(false)
}

fn verify_placement_file(placement_path: &Path, strict: bool) -> (usize, Vec<String>) {
    let mut failed = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut check = |ok: bool, text: String| {
        lines.push(format!("{}{}", if ok { "OK   " } else { "FAIL " }, text));
        if !ok {
            failed += 1;
        }
    };

    let raw_bytes = match fs::read(placement_path) {
        Ok(b) => b,
        Err(e) => {
            check(false, format!("read {}: {e}", placement_path.display()));
            return (failed, lines);
        }
    };
    let doc: PlacementFile = match serde_json::from_slice(&raw_bytes) {
        Ok(d) => d,
        Err(e) => {
            check(false, format!("parse JSON {}: {e}", placement_path.display()));
            return (failed, lines);
        }
    };

    let expected_seed_hex = sha256_hex(doc.test_only_key.seed_label_ascii.as_bytes());
    check(
        doc.test_only_key.seed_hex == expected_seed_hex,
        "seed_hex matches SHA-256 of seed_label_ascii".into(),
    );

    if let Ok(seed_bytes) = hex::decode(&doc.test_only_key.seed_hex) {
        if let Ok(seed_arr) = <[u8; 32]>::try_from(seed_bytes.as_slice()) {
            let sk = EdSigningKey::from_bytes(&seed_arr);
            let derived_raw = hex::encode(sk.verifying_key().as_bytes());
            check(
                derived_raw == doc.test_only_key.public_key_raw_hex,
                "public_key_raw_hex derived from seed".into(),
            );
        } else {
            check(false, "seed_hex is not 32 bytes".into());
        }
    } else {
        check(false, "seed_hex invalid hex".into());
    }

    let mut vk_opt: Option<EdVerifyingKey> = None;
    match EdVerifyingKey::from_public_key_pem(&doc.test_only_key.public_key_pem) {
        Ok(vk) => {
            check(
                hex::encode(vk.as_bytes()) == doc.test_only_key.public_key_raw_hex,
                "public_key_pem matches public_key_raw_hex".into(),
            );
            vk_opt = Some(vk);
        }
        Err(e) => check(false, format!("public_key_pem invalid: {e}")),
    }

    let target_digest = sha256_bytes(doc.cited_artifact_utf8.as_bytes());
    check(
        hex::encode(&target_digest) == doc.cited_artifact_sha256_hex,
        "cited_artifact_sha256_hex matches SHA-256 of cited_artifact_utf8".into(),
    );

    let mut by_id: BTreeMap<String, &PlacementCase> = BTreeMap::new();
    let mut unique_ids = true;
    for c in &doc.cases {
        if by_id.insert(c.id.clone(), c).is_some() {
            unique_ids = false;
        }
    }

    let vector_set = if unique_ids
        && doc.cases.len() == PAIR_PLACEMENT_SPECS.len()
        && PAIR_PLACEMENT_SPECS.iter().all(|(id, _, _)| by_id.contains_key(*id))
    {
        check(
            true,
            "cases contains the exact two Section 6 carrier-placement pair cases".into(),
        );
        Some(PlacementVectorSet::Pair)
    } else if unique_ids
        && doc.cases.len() == REMAINING_PLACEMENT_SPECS.len()
        && REMAINING_PLACEMENT_SPECS
            .iter()
            .all(|(id, _, _)| by_id.contains_key(*id))
    {
        check(
            true,
            "cases contains the exact six Section 6 carrier-placement remaining cases".into(),
        );
        Some(PlacementVectorSet::Remaining)
    } else if unique_ids
        && doc.cases.len() == EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS.len()
        && EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS
            .iter()
            .all(|(id, _, _)| by_id.contains_key(*id))
    {
        check(
            true,
            "cases contains the exact six Section 6 exclusive-carriage follow-up cases".into(),
        );
        Some(PlacementVectorSet::ExclusiveFollowup)
    } else {
        check(
            false,
            "cases must match the exact pair, remaining, or exclusive_followup Section 6 set"
                .into(),
        );
        None
    };

    let mut other_digest_opt: Option<Vec<u8>> = None;
    if matches!(
        vector_set,
        Some(PlacementVectorSet::Remaining | PlacementVectorSet::ExclusiveFollowup)
    ) {
        if let (Some(other_utf8), Some(other_sha_hex)) = (
            doc.other_artifact_utf8.as_deref(),
            doc.other_artifact_sha256_hex.as_deref(),
        ) {
            let other_dig = sha256_bytes(other_utf8.as_bytes());
            let ok = hex::encode(&other_dig) == other_sha_hex && other_dig != target_digest;
            check(
                ok,
                "other_artifact_sha256_hex matches SHA-256 of other_artifact_utf8 and differs from cited artifact".into(),
            );
            other_digest_opt = Some(other_dig);
        } else {
            check(
                false,
                "other_artifact_utf8 and other_artifact_sha256_hex are required".into(),
            );
        }
    }

    let citation_label = doc.profile_for_these_cases.citation_header_label;
    check(
        citation_label <= -65537,
        format!(
            "citation_header_label is in COSE private-use range (<= -65537): {citation_label}"
        ),
    );
    let (inspectable_ct, payload_citation_key) = match vector_set {
        Some(PlacementVectorSet::Remaining | PlacementVectorSet::ExclusiveFollowup) => (
            doc.profile_for_these_cases.inspectable_content_type.as_deref(),
            doc.profile_for_these_cases.payload_citation_key.as_deref(),
        ),
        _ => (None, None),
    };
    match vector_set {
        Some(PlacementVectorSet::Pair) => {
            check(
                doc.profile_for_these_cases.selected_carrier.as_deref()
                    == Some("protected_header")
                    && doc.profile_for_these_cases.exclusive_carriage,
                "profile_for_these_cases selects exclusive protected_header carriage".into(),
            );
        }
        Some(PlacementVectorSet::Remaining | PlacementVectorSet::ExclusiveFollowup) => {
            check(
                doc.profile_for_these_cases.exclusive_carriage
                    && inspectable_ct == Some("application/cbor")
                    && payload_citation_key == Some("x-refs"),
                "profile_for_these_cases defines exclusive carriage, inspectable_content_type, and payload_citation_key".into(),
            );
            if vector_set == Some(PlacementVectorSet::ExclusiveFollowup) {
                check(
                    doc.profile_for_these_cases.deterministic_cbor_payloads == Some(true),
                    "profile_for_these_cases sets deterministic_cbor_payloads=true".into(),
                );
            }
        }
        None => {
            check(
                doc.profile_for_these_cases.exclusive_carriage,
                "profile_for_these_cases sets exclusive_carriage=true".into(),
            );
        }
    }

    let active_specs: &[(&str, &str, &str)] = match vector_set {
        Some(PlacementVectorSet::Pair) => &PAIR_PLACEMENT_SPECS,
        Some(PlacementVectorSet::Remaining) => &REMAINING_PLACEMENT_SPECS,
        Some(PlacementVectorSet::ExclusiveFollowup) => &EXCLUSIVE_FOLLOWUP_PLACEMENT_SPECS,
        None => &[],
    };

    let mut parsed_map: BTreeMap<&str, ParsedSign1> = BTreeMap::new();
    let mut ctis: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut iss_vals: BTreeSet<String> = BTreeSet::new();
    let mut sub_vals: BTreeSet<String> = BTreeSet::new();
    let mut cited_digests: BTreeSet<Vec<u8>> = BTreeSet::new();

    for &(cid, exp_carrier, exp_pl_state) in active_specs {
        let Some(cobj) = by_id.get(cid) else {
            check(false, format!("{cid}: missing case"));
            continue;
        };
        let raw = match hex::decode(&cobj.statement_hex) {
            Ok(b) => b,
            Err(e) => {
                check(false, format!("{cid}: statement_hex decode failed: {e}"));
                continue;
            }
        };
        if cid == "noncanonical_cbor_carrier_rejected_strict" {
            let given_carrier = cobj.given.get("selected_carrier").map(String::as_str);
            let given_pl_state = cobj.given.get("payload_state").map(String::as_str);
            let given_ok = cobj.given.len() == 2
                && given_carrier == Some(exp_carrier)
                && given_pl_state == Some(exp_pl_state);
            check(
                given_ok,
                format!("{cid}: given matches {exp_carrier} + {exp_pl_state}"),
            );
            let strict_rejected = open_sign1(&raw, true).is_err();
            check(
                strict_rejected,
                format!("{cid}: strict RFC 8949 Section 4.2.1 decoder rejects non-minimal CBOR"),
            );
            match open_sign1(&raw, false) {
                Ok(s_perm) => {
                    if let Some(CborValue::Map(cwt)) = map_get(&s_perm.protected_map, CWT_CLAIMS) {
                        let iss_opt = match map_get(cwt, ISS) {
                            Some(CborValue::Tstr(v)) => Some(v.clone()),
                            _ => None,
                        };
                        let sub_opt = match map_get(cwt, SUB) {
                            Some(CborValue::Tstr(v)) => Some(v.clone()),
                            _ => None,
                        };
                        let cti_opt = match map_get(cwt, CTI) {
                            Some(CborValue::Bstr(v)) if !v.is_empty() => Some(v.clone()),
                            _ => None,
                        };
                        let claims_ok = iss_opt.is_some() && sub_opt.is_some() && cti_opt.is_some();
                        check(
                            claims_ok,
                            format!("{cid}: CWT claims carry iss, sub, and non-empty bstr cti"),
                        );
                        if claims_ok {
                            if let Some(v) = iss_opt {
                                iss_vals.insert(v);
                            }
                            if let Some(v) = sub_opt {
                                sub_vals.insert(v);
                            }
                            if let Some(v) = cti_opt {
                                ctis.insert(v);
                            }
                        }
                    } else {
                        check(false, format!("{cid}: CWT claims map (label 15) missing"));
                    }
                    let pl_perm_ok = s_perm.payload.as_deref().is_some_and(|p| !p.is_empty());
                    check(pl_perm_ok, format!("{cid}: attached signing input present"));
                    if let (Some(vk), Some(pl)) = (vk_opt.as_ref(), s_perm.payload.as_deref()) {
                        check(
                            pl_perm_ok
                                && ed_verify_strict(
                                    vk,
                                    &to_be_signed(&s_perm.protected, pl, b""),
                                    &s_perm.signature,
                                ),
                            format!("{cid}: permissive control confirms Ed25519 signature over non-canonical bytes"),
                        );
                    }
                }
                Err(e) => check(false, format!("{cid}: permissive decode failed: {e}")),
            }
            let req_fields = [
                ("whole_statement_carriage", "REJECTED_NONCANONICAL_CBOR"),
                ("authenticated_selected_citation_match", "NOT_EVALUATED"),
                ("match_scope", "NONE"),
                ("protected_header_citation", "NOT_EVALUATED"),
                ("unprotected_citation", "NOT_EVALUATED"),
            ];
            check(
                cobj.expected.len() == req_fields.len()
                    && req_fields.iter().all(|(f, _)| cobj.expected.contains_key(*f)),
                format!("{cid}: expected object has exact 5 Section 6 reporting fields"),
            );
            for (f, val) in req_fields {
                check(
                    cobj.expected.get(f).map(String::as_str) == Some(val),
                    format!("{cid}: {f} == {val:?}"),
                );
            }
            continue;
        }
        let s = match open_sign1(&raw, strict) {
            Ok(p) => {
                check(
                    p.tagged,
                    format!("{cid}: decoded strict RFC 8949 Tag 18 COSE_Sign1 ({}B)", raw.len()),
                );
                p
            }
            Err(e) => {
                check(false, format!("{cid}: COSE_Sign1 decode failed: {e}"));
                continue;
            }
        };

        let given_carrier = cobj.given.get("selected_carrier").map(String::as_str);
        let given_pl_state = cobj.given.get("payload_state").map(String::as_str);
        let given_ok = cobj.given.len() == 2
            && given_carrier == Some(exp_carrier)
            && given_pl_state == Some(exp_pl_state);
        check(
            given_ok,
            format!("{cid}: given matches {exp_carrier} + {exp_pl_state}"),
        );

        let unprot_slice = &s.raw_bytes[s.unprotected_span.0..s.unprotected_span.1];
        let unprot_pairs = match parse_cbor_exact(unprot_slice, strict) {
            Ok(item) => match item.value {
                CborValue::Map(m) => m,
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        };

        let alg_ok =
            matches!(map_get(&s.protected_map, ALG), Some(CborValue::Nint(n)) if *n == EDDSA);
        check(alg_ok, format!("{cid}: protected header alg == EdDSA (-8)"));

        match cid {
            "hash_envelope_preimage_unavailable_scoped_match" => {
                let ok_259 = matches!(
                    map_get(&s.protected_map, HASH_ENVELOPE_PREIMAGE_CT),
                    Some(CborValue::Tstr(t)) if t == "application/octet-stream"
                );
                let no_ct = map_get(&s.protected_map, CONTENT_TYPE).is_none();
                check(
                    ok_259 && no_ct,
                    format!("{cid}: RFC 9995 hash envelope sets label 259=application/octet-stream and omits label 3"),
                );
            }
            "opaque_attached_payload_scoped_match"
            | "detached_signing_input_unavailable_header_read_only"
            | "opaque_attached_payload_scoped_mismatch" => {
                let cty_ok = matches!(
                    map_get(&s.protected_map, CONTENT_TYPE),
                    Some(CborValue::Tstr(t)) if t == "application/octet-stream"
                );
                check(
                    cty_ok,
                    format!("{cid}: protected header content_type == application/octet-stream"),
                );
            }
            _ => {
                let cty_ok = matches!(
                    map_get(&s.protected_map, CONTENT_TYPE),
                    Some(CborValue::Tstr(t)) if inspectable_ct == Some(t.as_str())
                );
                check(
                    cty_ok,
                    format!("{cid}: protected header content_type == {:?}", inspectable_ct),
                );
            }
        }

        let observed_pl_state = classify_section6_payload(
            &s.protected_map,
            &unprot_pairs,
            s.payload.as_deref(),
            inspectable_ct,
            payload_citation_key,
            strict,
        );
        check(
            observed_pl_state == exp_pl_state,
            format!("{cid}: signed bytes classify payload state as {exp_pl_state} (observed={observed_pl_state})"),
        );

        if let Some(CborValue::Map(cwt)) = map_get(&s.protected_map, CWT_CLAIMS) {
            let iss_opt = match map_get(cwt, ISS) {
                Some(CborValue::Tstr(v)) => Some(v.clone()),
                _ => None,
            };
            let sub_opt = match map_get(cwt, SUB) {
                Some(CborValue::Tstr(v)) => Some(v.clone()),
                _ => None,
            };
            let cti_opt = match map_get(cwt, CTI) {
                Some(CborValue::Bstr(v)) if !v.is_empty() => Some(v.clone()),
                _ => None,
            };
            check(
                iss_opt.is_some() && sub_opt.is_some() && cti_opt.is_some(),
                format!("{cid}: CWT claims carry iss, sub, and non-empty bstr cti"),
            );
            if let Some(v) = iss_opt {
                iss_vals.insert(v);
            }
            if let Some(v) = sub_opt {
                sub_vals.insert(v);
            }
            if let Some(v) = cti_opt {
                ctis.insert(v);
            }
        } else {
            check(false, format!("{cid}: CWT claims map (label 15) missing"));
        }

        let (prot_state, prot_dig) = extract_single_sha256_citation(&s.protected_map, citation_label);
        let (unprot_state, unprot_dig) =
            extract_single_sha256_citation(&unprot_pairs, citation_label);
        let unprot_present = map_get(&unprot_pairs, citation_label).is_some();

        check(
            prot_state == "ABSENT" || prot_state == "ONE",
            format!("{cid}: protected header citation is ABSENT or ONE ({prot_state})"),
        );
        check(
            unprot_state == "ABSENT" || unprot_state == "ONE",
            format!("{cid}: unprotected header citation is ABSENT or ONE ({unprot_state})"),
        );

        if cid == "unprotected_only_matches_bytes_but_is_not_used"
            || cid == "selected_payload_match_with_tampered_unprotected_header"
        {
            let exp_unprot_dig = if cid == "selected_payload_match_with_tampered_unprotected_header" {
                other_digest_opt.as_deref()
            } else {
                Some(target_digest.as_slice())
            };
            check(
                unprot_pairs.len() == 1
                    && unprot_state == "ONE"
                    && exp_unprot_dig.is_some()
                    && unprot_dig.as_deref() == exp_unprot_dig,
                format!("{cid}: unprotected header carries only the SHA-256 citation"),
            );
        } else {
            check(unprot_pairs.is_empty(), format!("{cid}: unprotected header is empty"));
        }

        let (payload_cit_state, payload_cit_dig) = if observed_pl_state == "inspected_with_citation" {
            match (s.payload.as_deref(), payload_citation_key) {
                (Some(pl), Some(pck)) => match parse_cbor_exact(pl, strict) {
                    Ok(item) => match item.value {
                        CborValue::Map(m) => extract_single_sha256_citation_tstr(&m, pck),
                        _ => ("MALFORMED", None),
                    },
                    Err(_) => ("MALFORMED", None),
                },
                _ => ("ABSENT", None),
            }
        } else {
            ("ABSENT", None)
        };
        if observed_pl_state == "inspected_with_citation" {
            check(
                payload_cit_state == "ONE",
                format!("{cid}: inspected payload carries ONE SHA-256 citation under {:?}", payload_citation_key),
            );
            if cid == "dual_carrier_same_citation_under_exclusive_carriage" {
                check(
                    payload_cit_dig.as_deref() == Some(target_digest.as_slice()),
                    format!("{cid}: dual-carrier payload citation matches cited artifact digest"),
                );
            } else if cid == "dual_carrier_conflicting_citations_under_exclusive_carriage" {
                check(
                    other_digest_opt.as_deref().is_some()
                        && payload_cit_dig.as_deref() == other_digest_opt.as_deref()
                        && payload_cit_dig.as_deref() != Some(target_digest.as_slice()),
                    format!("{cid}: dual-carrier payload citation matches other_artifact (conflicts with protected)"),
                );
            }
        }

        match cid {
            "opaque_attached_payload_scoped_match"
            | "detached_signing_input_unavailable_header_read_only"
            | "hash_envelope_preimage_unavailable_scoped_match"
            | "protected_reference_and_inspected_payload_has_no_citation"
            | "dual_carrier_same_citation_under_exclusive_carriage"
            | "dual_carrier_conflicting_citations_under_exclusive_carriage"
            | "section13_protected_ref_visible_payload_withheld" => {
                check(
                    prot_state == "ONE" && prot_dig.as_deref() == Some(target_digest.as_slice()),
                    format!("{cid}: protected header carries ONE SHA-256 citation matching cited artifact"),
                );
                if let Some(ref dig) = prot_dig {
                    cited_digests.insert(dig.clone());
                }
            }
            "opaque_attached_payload_scoped_mismatch" => {
                let matches_other = prot_state == "ONE"
                    && other_digest_opt.as_deref().is_some()
                    && prot_dig.as_deref() == other_digest_opt.as_deref()
                    && prot_dig.as_deref() != Some(target_digest.as_slice());
                check(
                    matches_other,
                    format!("{cid}: protected header carries ONE SHA-256 citation matching other_artifact (not cited artifact)"),
                );
            }
            _ => {
                check(prot_state == "ABSENT", format!("{cid}: protected header citation is ABSENT"));
            }
        }

        let mut sig_verified = false;
        if exp_pl_state == "detached_signing_input_unavailable" {
            check(s.payload.is_none(), format!("{cid}: payload element is CBOR nil (detached)"));
            if let Some(vk) = vk_opt.as_ref() {
                check(
                    !ed_verify_strict(vk, &to_be_signed(&s.protected, b"", b""), &s.signature),
                    format!("{cid}: signature fails over empty detached payload b''"),
                );
                check(
                    !ed_verify_strict(vk, &to_be_signed(&s.protected, &[0u8; 32], b""), &s.signature),
                    format!("{cid}: signature fails over wrong all-zero detached payload"),
                );
            } else {
                check(false, format!("{cid}: verifier key unavailable"));
            }
        } else {
            let pl_present = s.payload.as_ref().map(|b| !b.is_empty()).unwrap_or(false);
            check(
                pl_present,
                format!(
                    "{cid}: attached payload present ({}B)",
                    s.payload.as_ref().map(|b| b.len()).unwrap_or(0)
                ),
            );
            if let (Some(vk), Some(pl)) = (vk_opt.as_ref(), s.payload.as_deref()) {
                let tbs = to_be_signed(&s.protected, pl, b"");
                sig_verified = ed_verify_strict(vk, &tbs, &s.signature);
                check(
                    sig_verified,
                    format!("{cid}: Ed25519 verify_strict valid over raw protected + attached payload"),
                );
                if prot_state == "ONE" {
                    if let Some(ref dig) = prot_dig {
                        if let Some(pos) =
                            s.protected.windows(dig.len()).position(|w| w == dig.as_slice())
                        {
                            let mut tampered_p = s.protected.clone();
                            tampered_p[pos] ^= 0x01;
                            let tampered_tbs = to_be_signed(&tampered_p, pl, b"");
                            check(
                                !ed_verify_strict(vk, &tampered_tbs, &s.signature),
                                format!("{cid}: signature fails when 1 bit of protected citation digest flips"),
                            );
                        } else {
                            check(
                                false,
                                format!("{cid}: citation digest bytes not found in raw protected header"),
                            );
                        }
                    }
                }
                if cid == "unprotected_only_matches_bytes_but_is_not_used"
                    || cid == "selected_payload_match_with_tampered_unprotected_header"
                {
                    let exp_u_dig = if cid == "selected_payload_match_with_tampered_unprotected_header" {
                        other_digest_opt.as_deref()
                    } else {
                        Some(target_digest.as_slice())
                    };
                    let u_slice = &raw[s.unprotected_span.0..s.unprotected_span.1];
                    let malleable_ok = if prot_state == "ABSENT" {
                        if let Some(rel_pos) = exp_u_dig.and_then(|d| {
                            u_slice.windows(d.len()).position(|w| w == d)
                        }) {
                            let mut tampered_raw = raw.clone();
                            tampered_raw[s.unprotected_span.0 + rel_pos] ^= 0x01;
                            match open_sign1(&tampered_raw, strict) {
                                Ok(s2) => {
                                    let u2_slice =
                                        &s2.raw_bytes[s2.unprotected_span.0..s2.unprotected_span.1];
                                    s2.protected == s.protected
                                        && u2_slice != u_slice
                                        && s2.payload == s.payload
                                        && s2.payload.as_deref().is_some_and(|pl2| {
                                            ed_verify_strict(
                                                vk,
                                                &to_be_signed(&s2.protected, pl2, b""),
                                                &s2.signature,
                                            )
                                        })
                                }
                                Err(_) => false,
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    check(
                        malleable_ok,
                        format!("{cid}: signature still verifies when 1 bit of unprotected citation flips (malleability control)"),
                    );
                }
            } else {
                check(false, format!("{cid}: verifier key or attached payload unavailable"));
            }
        }

        if given_ok && observed_pl_state == exp_pl_state {
            let computed = report_section6_carrier(
                given_carrier.unwrap_or(""),
                observed_pl_state,
                sig_verified,
                prot_state,
                prot_dig.as_deref(),
                unprot_present,
                &target_digest,
                payload_cit_state,
                payload_cit_dig.as_deref(),
                doc.profile_for_these_cases.exclusive_carriage,
            );
            let req_fields = [
                "whole_statement_carriage",
                "authenticated_selected_citation_match",
                "match_scope",
                "protected_header_citation",
                "unprotected_citation",
            ];
            check(
                cobj.expected.len() == req_fields.len()
                    && req_fields.iter().all(|f| cobj.expected.contains_key(*f)),
                format!("{cid}: expected object has exact 5 Section 6 reporting fields"),
            );
            for f in req_fields {
                check(
                    computed.get(f) == cobj.expected.get(f),
                    format!("{cid}: {f} == {:?}", cobj.expected.get(f)),
                );
            }
        } else {
            check(
                false,
                format!("{cid}: reporting fields not computed because given/payload state check failed"),
            );
        }

        parsed_map.insert(cid, s);
    }

    match vector_set {
        Some(PlacementVectorSet::Pair) => {
            check(ctis.len() == 2, "Case A and Case B have distinct cti values".into());
            check(
                iss_vals.len() == 1 && sub_vals.len() == 1,
                "Case A and Case B share identical iss and sub".into(),
            );
            check(
                cited_digests.len() == 1,
                "Case A and Case B cite identical artifact SHA-256 digest".into(),
            );
        }
        Some(PlacementVectorSet::Remaining | PlacementVectorSet::ExclusiveFollowup) => {
            check(ctis.len() == 6, "all six statements have distinct cti values".into());
            check(
                iss_vals.len() == 1 && sub_vals.len() == 1,
                "all six statements share identical iss and sub".into(),
            );
        }
        None => {}
    }

    // Post-evaluation reviewer controls using generator_disclosure
    match hex::decode(&doc.generator_disclosure.detached_payload_hex) {
        Ok(det_bytes) => {
            check(
                sha256_hex(&det_bytes) == doc.generator_disclosure.detached_payload_sha256_hex,
                "control: disclosed detached bytes match generator_disclosure.detached_payload_sha256_hex".into(),
            );
            match vector_set {
                Some(PlacementVectorSet::Pair) => {
                    if let (Some(vk), Some(sa), Some(sb)) = (
                        vk_opt.as_ref(),
                        parsed_map.get("opaque_attached_payload_scoped_match"),
                        parsed_map.get("detached_signing_input_unavailable_header_read_only"),
                    ) {
                        check(
                            ed_verify_strict(
                                vk,
                                &to_be_signed(&sb.protected, &det_bytes, b""),
                                &sb.signature,
                            ),
                            "control: Case B signature is cryptographically valid over disclosed detached bytes".into(),
                        );
                        check(
                            !ed_verify_strict(
                                vk,
                                &to_be_signed(&sa.protected, &det_bytes, b""),
                                &sa.signature,
                            ),
                            "control: Case A signature fails when payload is swapped with Case B detached bytes".into(),
                        );
                    } else {
                        check(false, "control: missing key or parsed cases".into());
                    }
                }
                Some(PlacementVectorSet::Remaining) => {
                    if let (Some(vk), Some(sc3), Some(sc4)) = (
                        vk_opt.as_ref(),
                        parsed_map.get("selected_payload_unavailable"),
                        parsed_map.get("selected_payload_inspected_and_citation_absent"),
                    ) {
                        check(
                            ed_verify_strict(
                                vk,
                                &to_be_signed(&sc3.protected, &det_bytes, b""),
                                &sc3.signature,
                            ),
                            "control: C3 signature is cryptographically valid over disclosed detached bytes".into(),
                        );
                        check(
                            !ed_verify_strict(
                                vk,
                                &to_be_signed(&sc4.protected, &det_bytes, b""),
                                &sc4.signature,
                            ),
                            "control: C4 signature fails when payload is swapped with C3 detached bytes".into(),
                        );
                        let hidden_ok = match (parse_cbor_exact(&det_bytes, strict), payload_citation_key) {
                            (Ok(item), Some(pck)) => match item.value {
                                CborValue::Map(m) => {
                                    let (st_h, dig_h) = extract_single_sha256_citation_tstr(&m, pck);
                                    st_h == "ONE" && dig_h.as_deref() == Some(target_digest.as_slice())
                                }
                                _ => false,
                            },
                            _ => false,
                        };
                        check(
                            hidden_ok,
                            "control: disclosed C3 detached CBOR payload carries one citation of cited artifact under payload_citation_key".into(),
                        );
                    } else {
                        check(false, "control: missing key or parsed C3/C4 cases".into());
                    }

                    if let (Some(pre_hex), Some(pre_sha), Some(sc1)) = (
                        doc.generator_disclosure.hash_envelope_preimage_hex.as_deref(),
                        doc.generator_disclosure.hash_envelope_preimage_sha256_hex.as_deref(),
                        parsed_map.get("hash_envelope_preimage_unavailable_scoped_match"),
                    ) {
                        match hex::decode(pre_hex) {
                            Ok(pre_bytes) => {
                                let pre_dig = sha256_bytes(&pre_bytes);
                                check(
                                    hex::encode(&pre_dig) == pre_sha
                                        && sc1.payload.as_deref() == Some(pre_dig.as_slice()),
                                    "control: C1 hash-envelope payload equals SHA-256 of disclosed preimage".into(),
                                );
                            }
                            Err(e) => check(
                                false,
                                format!("control: invalid hash_envelope_preimage_hex: {e}"),
                            ),
                        }
                    } else {
                        check(
                            false,
                            "control: generator_disclosure.hash_envelope_preimage_hex/sha256_hex and C1 required".into(),
                        );
                    }
                }
                Some(PlacementVectorSet::ExclusiveFollowup) => {
                    if let (Some(vk), Some(sc8d), Some(sc7)) = (
                        vk_opt.as_ref(),
                        parsed_map.get("section13_protected_ref_visible_payload_withheld"),
                        parsed_map.get("selected_payload_inspected_and_citation_matches"),
                    ) {
                        check(
                            ed_verify_strict(
                                vk,
                                &to_be_signed(&sc8d.protected, &det_bytes, b""),
                                &sc8d.signature,
                            ),
                            "control: C8d signature is cryptographically valid over disclosed detached bytes".into(),
                        );
                        check(
                            !ed_verify_strict(
                                vk,
                                &to_be_signed(&sc7.protected, &det_bytes, b""),
                                &sc7.signature,
                            ),
                            "control: C7 signature fails when payload is swapped with C8d detached bytes".into(),
                        );
                    } else {
                        check(false, "control: missing key or parsed C7/C8d cases".into());
                    }
                }
                None => {}
            }
        }
        Err(e) => check(false, format!("control: invalid detached_payload_hex: {e}")),
    }

    (failed, lines)
}

fn cmd_verify_placement(placement_path: &Path, strict: bool) -> ExitCode {
    let (failed, lines) = verify_placement_file(placement_path, strict);
    for line in &lines {
        println!("{line}");
    }
    println!(
        "{}: {failed} check(s) failed ({} checks)",
        if failed == 0 { "ALL OK" } else { "FAILED" },
        lines.len()
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_inspect_batch(strict: bool) -> ExitCode {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let hx = line.trim();
        if hx.is_empty() {
            continue;
        }
        let res = match hex::decode(hx) {
            Err(e) => json!({ "ok": false, "err": format!("hex: {e}") }),
            Ok(raw) => match open_sign1(&raw, strict) {
                Err(e) => json!({ "ok": false, "err": e.to_string() }),
                Ok(s) => {
                    let tbs_digest = s
                        .payload
                        .as_deref()
                        .map(|pl| sha256_hex(&to_be_signed(&s.protected, pl, b"")));
                    if s.tagged {
                        let rs = s.raw_splice_0xa0().unwrap();
                        let cr = s.canonical_reencode_0xa0().unwrap();
                        json!({
                            "ok": true,
                            "tagged": true,
                            "sha256_whole": sha256_hex(&raw),
                            "sha256_tbs": tbs_digest,
                            "sha256_raw_splice_0xa0": sha256_hex(&rs),
                            "sha256_canonical_0xa0": sha256_hex(&cr),
                        })
                    } else {
                        json!({
                            "ok": true,
                            "tagged": false,
                            "sha256_whole": sha256_hex(&raw),
                            "sha256_tbs": tbs_digest,
                            "sha256_raw_splice_0xa0": null,
                            "sha256_canonical_0xa0": null,
                        })
                    }
                }
            },
        };
        println!("{res}");
    }
    ExitCode::SUCCESS
}

fn cmd_verify_es256(pem_path: &Path, tbs_hex: &str, sig_hex: &str) -> ExitCode {
    let pem = fs::read_to_string(pem_path).expect("read pem");
    let vk = P256VerifyingKey::from_public_key_pem(&pem).expect("parse p256 pem");
    let tbs = hex::decode(tbs_hex.trim()).expect("tbs hex");
    let sig_bytes = hex::decode(sig_hex.trim()).expect("sig hex");
    let ok = P256Signature::from_slice(&sig_bytes)
        .map(|sig| vk.verify(&tbs, &sig).is_ok())
        .unwrap_or(false);
    println!("{}", json!({ "engine": "rust_p256", "valid": ok }));
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[derive(Debug, Deserialize)]
struct MatrixFile {
    test_only_key: TriadKey,
    cited_artifact_sha256_hex: String,
    profile_for_these_cases: PlacementProfile,
    cells: Vec<MatrixCell>,
}

#[derive(Debug, Deserialize)]
struct MatrixCell {
    id: String,
    statement_hex: String,
    given: BTreeMap<String, String>,
    expected: BTreeMap<String, String>,
}

fn cmd_verify_matrix(matrix_path: &Path, strict: bool) -> ExitCode {
    let raw_bytes = match fs::read(matrix_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {}: {e}", matrix_path.display());
            return ExitCode::from(1);
        }
    };
    let doc: MatrixFile = match serde_json::from_slice(&raw_bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("parse {}: {e}", matrix_path.display());
            return ExitCode::from(1);
        }
    };
    let Ok(vk) = EdVerifyingKey::from_public_key_pem(&doc.test_only_key.public_key_pem) else {
        eprintln!("invalid public_key_pem");
        return ExitCode::from(1);
    };
    let Ok(target_digest) = hex::decode(&doc.cited_artifact_sha256_hex) else {
        eprintln!("invalid cited_artifact_sha256_hex");
        return ExitCode::from(1);
    };
    let label = doc.profile_for_these_cases.citation_header_label;
    let ict = doc.profile_for_these_cases.inspectable_content_type.as_deref();
    let pck = doc.profile_for_these_cases.payload_citation_key.as_deref();
    let excl = doc.profile_for_these_cases.exclusive_carriage;

    let mut results = Vec::new();
    let mut divergences = 0usize;
    for cell in &doc.cells {
        let selected_carrier = cell
            .given
            .get("selected_carrier")
            .map(String::as_str)
            .unwrap_or("");
        let raw = match hex::decode(&cell.statement_hex) {
            Ok(b) => b,
            Err(e) => {
                divergences += 1;
                results.push(json!({
                    "id": cell.id,
                    "matches_expected": false,
                    "error": format!("invalid_hex: {e}"),
                }));
                continue;
            }
        };
        let computed = match open_sign1(&raw, strict) {
            Err(_) => {
                let mut m = BTreeMap::new();
                m.insert("whole_statement_carriage".into(), "REJECTED_NONCANONICAL_CBOR".into());
                m.insert("authenticated_selected_citation_match".into(), "NOT_EVALUATED".into());
                m.insert("match_scope".into(), "NONE".into());
                m.insert("protected_header_citation".into(), "NOT_EVALUATED".into());
                m.insert("unprotected_citation".into(), "NOT_EVALUATED".into());
                m
            }
            Ok(s) => {
                let unprot_slice = &s.raw_bytes[s.unprotected_span.0..s.unprotected_span.1];
                let unprot_pairs = match parse_cbor_exact(unprot_slice, strict) {
                    Ok(item) => match item.value {
                        CborValue::Map(m) => m,
                        _ => Vec::new(),
                    },
                    Err(_) => Vec::new(),
                };
                let pl_state = classify_section6_payload(
                    &s.protected_map,
                    &unprot_pairs,
                    s.payload.as_deref(),
                    ict,
                    pck,
                    strict,
                );
                let alg_ok =
                    matches!(map_get(&s.protected_map, ALG), Some(CborValue::Nint(n)) if *n == EDDSA);
                let sig_verified = match s.payload.as_deref() {
                    Some(pl) if alg_ok => {
                        ed_verify_strict(&vk, &to_be_signed(&s.protected, pl, b""), &s.signature)
                    }
                    _ => false,
                };
                let (prot_state, prot_dig) =
                    extract_single_sha256_citation(&s.protected_map, label);
                let unprot_present = map_get(&unprot_pairs, label).is_some();
                let (pl_cit_state, pl_cit_dig) = if pl_state == "inspected_with_citation" {
                    match (s.payload.as_deref(), pck) {
                        (Some(pl), Some(k)) => match parse_cbor_exact(pl, strict) {
                            Ok(item) => match item.value {
                                CborValue::Map(m) => extract_single_sha256_citation_tstr(&m, k),
                                _ => ("MALFORMED", None),
                            },
                            Err(_) => ("MALFORMED", None),
                        },
                        _ => ("ABSENT", None),
                    }
                } else {
                    ("ABSENT", None)
                };
                report_section6_carrier(
                    selected_carrier,
                    pl_state,
                    sig_verified,
                    prot_state,
                    prot_dig.as_deref(),
                    unprot_present,
                    &target_digest,
                    pl_cit_state,
                    pl_cit_dig.as_deref(),
                    excl,
                )
            }
        };
        let matches = computed == cell.expected;
        if !matches {
            divergences += 1;
        }
        results.push(json!({
            "id": cell.id,
            "matches_expected": matches,
            "computed": computed,
        }));
    }
    println!(
        "{}",
        json!({
            "ok": divergences == 0,
            "total": results.len(),
            "divergences": divergences,
            "cells": results,
        })
    );
    if divergences == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: scitt-common-layer-verifier <verify <dir> [--allow-noncanonical] | verify-triad <triad.json> [--allow-noncanonical] | verify-placement <placement.json> [--allow-noncanonical] | verify-matrix <matrix.json> [--allow-noncanonical] | inspect-batch [--allow-noncanonical] | verify-es256 <pem> <tbs_hex> <sig_hex>>");
        return ExitCode::from(2);
    }
    let strict = !args.iter().any(|a| a == "--allow-noncanonical");
    match args[1].as_str() {
        "verify" if args.len() >= 3 => cmd_verify(Path::new(&args[2]), strict),
        "verify-triad" if args.len() >= 3 => cmd_verify_triad(Path::new(&args[2]), strict),
        "verify-placement" if args.len() >= 3 => cmd_verify_placement(Path::new(&args[2]), strict),
        "verify-matrix" if args.len() >= 3 => cmd_verify_matrix(Path::new(&args[2]), strict),
        "inspect-batch" => cmd_inspect_batch(strict),
        "verify-es256" if args.len() >= 5 => {
            cmd_verify_es256(Path::new(&args[2]), &args[3], &args[4])
        }
        _ => ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp_path(tag: &str) -> std::path::PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust_triad_{tag}_{}_{}.json",
            std::process::id(),
            seq
        ))
    }

    #[test]
    fn verify_triad_strict_passes_and_rejects_tamper() {
        let triad_path = Path::new("../vectors/open_issue_9_cti_collision/cti_collision_triad.json");
        let (failed, _) = verify_triad_file(triad_path, true);
        assert_eq!(failed, 0, "expected strict triad verification to pass");

        let base_val: serde_json::Value =
            serde_json::from_slice(&fs::read(triad_path).expect("read triad")).expect("json");

        // 1. Tampered s1 signature rejected
        let mut val = base_val.clone();
        let s1_hex = val["statements_hex"]["s1"].as_str().expect("s1 hex");
        let mut s1_bytes = hex::decode(s1_hex).expect("decode");
        let last = s1_bytes.len() - 1;
        s1_bytes[last] ^= 0x01;
        val["statements_hex"]["s1"] = serde_json::Value::String(hex::encode(s1_bytes));
        let tmp = unique_tmp_path("tamper_sig");
        fs::write(&tmp, serde_json::to_vec(&val).expect("ser")).expect("write tmp");
        let (tamper_failed, _) = verify_triad_file(&tmp, true);
        let _ = fs::remove_file(&tmp);
        assert!(tamper_failed > 0, "expected tampered triad to fail");

        // 2. Empty pools {} rejected (no vacuous pass)
        let mut val_pools = base_val.clone();
        val_pools["pools"] = serde_json::json!({});
        let tmp_p = unique_tmp_path("empty_pools");
        fs::write(&tmp_p, serde_json::to_vec(&val_pools).expect("ser")).expect("write tmp");
        let (pools_failed, _) = verify_triad_file(&tmp_p, true);
        let _ = fs::remove_file(&tmp_p);
        assert!(pools_failed > 0, "expected empty pools to fail");

        // 3. Extra 5th statement rejected
        let mut val_extra = base_val.clone();
        val_extra["statements_hex"]["s5_extra"] = base_val["statements_hex"]["s1"].clone();
        let tmp_e = unique_tmp_path("extra_stmt");
        fs::write(&tmp_e, serde_json::to_vec(&val_extra).expect("ser")).expect("write tmp");
        let (extra_failed, _) = verify_triad_file(&tmp_e, true);
        let _ = fs::remove_file(&tmp_e);
        assert!(extra_failed > 0, "expected extra 5th statement to fail");

        // 4. Non-map s3 payload returns failure cleanly (zero panic)
        let mut val_arr = base_val.clone();
        // Tag 18 COSE_Sign1 with array payload [1,2] (0x820102)
        val_arr["statements_hex"]["s3"] = serde_json::Value::String("d28443a10127a04382010240".into());
        let tmp_a = unique_tmp_path("nonmap_s3");
        fs::write(&tmp_a, serde_json::to_vec(&val_arr).expect("ser")).expect("write tmp");
        let (arr_failed, _) = verify_triad_file(&tmp_a, true);
        let _ = fs::remove_file(&tmp_a);
        assert!(arr_failed > 0, "expected non-map s3 payload to fail without panicking");
    }

    #[test]
    fn verify_placement_strict_passes_and_rejects_tamper() {
        let pl_path = Path::new("../vectors/section_6_carrier_placement/carrier_placement_pair.json");
        let (failed, lines) = verify_placement_file(pl_path, true);
        assert_eq!(failed, 0, "expected strict placement verification to pass: {lines:?}");

        let base_val: serde_json::Value =
            serde_json::from_slice(&fs::read(pl_path).expect("read placement")).expect("json");

        // 1. Tampered Case A signature rejected
        let mut val_sig = base_val.clone();
        let hex_a = val_sig["cases"][0]["statement_hex"].as_str().expect("case A hex");
        let mut bytes_a = hex::decode(hex_a).expect("decode");
        let last = bytes_a.len() - 1;
        bytes_a[last] ^= 0x01;
        val_sig["cases"][0]["statement_hex"] = serde_json::Value::String(hex::encode(bytes_a));
        let tmp_s = unique_tmp_path("pl_tamper_sig");
        fs::write(&tmp_s, serde_json::to_vec(&val_sig).expect("ser")).expect("write tmp");
        let (sig_failed, _) = verify_placement_file(&tmp_s, true);
        let _ = fs::remove_file(&tmp_s);
        assert!(sig_failed > 0, "expected tampered Case A signature to fail");

        // 2. Non-private-use citation_header_label (-100) rejected
        let mut val_lbl = base_val.clone();
        val_lbl["profile_for_these_cases"]["citation_header_label"] = serde_json::json!(-100);
        let tmp_l = unique_tmp_path("pl_bad_label");
        fs::write(&tmp_l, serde_json::to_vec(&val_lbl).expect("ser")).expect("write tmp");
        let (lbl_failed, _) = verify_placement_file(&tmp_l, true);
        let _ = fs::remove_file(&tmp_l);
        assert!(lbl_failed > 0, "expected non-private-use label -100 to fail");

        // 3. Falsified Case B expected field rejected
        let mut val_exp = base_val.clone();
        val_exp["cases"][1]["expected"]["protected_header_citation"] =
            serde_json::Value::String("AUTHENTICATED".into());
        let tmp_e = unique_tmp_path("pl_bad_expected");
        fs::write(&tmp_e, serde_json::to_vec(&val_exp).expect("ser")).expect("write tmp");
        let (exp_failed, _) = verify_placement_file(&tmp_e, true);
        let _ = fs::remove_file(&tmp_e);
        assert!(exp_failed > 0, "expected falsified Case B expected field to fail");
    }

    #[test]
    fn verify_placement_remaining_strict_passes_and_rejects_damaged_vectors() {
        let rem_path =
            Path::new("../vectors/section_6_carrier_placement/carrier_placement_remaining.json");
        let (failed, lines) = verify_placement_file(rem_path, true);
        assert_eq!(
            failed, 0,
            "expected strict remaining-6 placement verification to pass: {lines:?}"
        );

        let base_val: serde_json::Value =
            serde_json::from_slice(&fs::read(rem_path).expect("read remaining")).expect("json");

        let assert_rejected = |mutated: &serde_json::Value, tag: &str| {
            use std::io::Write as _;
            let payload = serde_json::to_vec(mutated).expect("ser");
            let mut created_path = None;
            for _ in 0..32 {
                let candidate = unique_tmp_path(tag);
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(mut f) => {
                        f.write_all(&payload).expect("write tmp");
                        created_path = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create exclusive tmp file failed: {e}"),
                }
            }
            let tmp = created_path.expect("allocated exclusive tmp file");
            let (f, _) = verify_placement_file(&tmp, true);
            let _ = fs::remove_file(&tmp);
            assert!(f > 0, "expected damaged vector `{tag}` to be rejected");
        };

        // 1. C1 tampered signature rejected
        let mut v_c1_sig = base_val.clone();
        let mut c1_bytes = hex::decode(v_c1_sig["cases"][0]["statement_hex"].as_str().unwrap()).unwrap();
        let last = c1_bytes.len() - 1;
        c1_bytes[last] ^= 0x01;
        v_c1_sig["cases"][0]["statement_hex"] = serde_json::Value::String(hex::encode(c1_bytes));
        assert_rejected(&v_c1_sig, "rem_c1_sig");

        // 2. C1 tampered hash_envelope_preimage_hex rejected
        let mut v_c1_pre = base_val.clone();
        let bad_pre = b"tampered preimage bytes";
        v_c1_pre["generator_disclosure"]["hash_envelope_preimage_hex"] =
            serde_json::Value::String(hex::encode(bad_pre));
        v_c1_pre["generator_disclosure"]["hash_envelope_preimage_sha256_hex"] =
            serde_json::Value::String(sha256_hex(bad_pre));
        assert_rejected(&v_c1_pre, "rem_c1_preimage");

        // 3. C1 misclassified given.payload_state rejected
        let mut v_c1_state = base_val.clone();
        v_c1_state["cases"][0]["given"]["payload_state"] =
            serde_json::Value::String("attached_opaque".into());
        assert_rejected(&v_c1_state, "rem_c1_state");

        // 4. C2 falsified expected match (MATCHES instead of DOES_NOT_MATCH) rejected
        let mut v_c2_exp = base_val.clone();
        v_c2_exp["cases"][1]["expected"]["authenticated_selected_citation_match"] =
            serde_json::Value::String("MATCHES".into());
        assert_rejected(&v_c2_exp, "rem_c2_exp");

        // 5. C3 tampered detached payload disclosure (valid sha256 updated, wrong signed bytes) rejected
        let mut v_c3_det = base_val.clone();
        let bad_det = b"\xa1\x01\x02";
        v_c3_det["generator_disclosure"]["detached_payload_hex"] =
            serde_json::Value::String(hex::encode(bad_det));
        v_c3_det["generator_disclosure"]["detached_payload_sha256_hex"] =
            serde_json::Value::String(sha256_hex(bad_det));
        assert_rejected(&v_c3_det, "rem_c3_detached");

        // 6. C4 falsified carriage (INDETERMINATE instead of NONCONFORMING) rejected
        let mut v_c4_exp = base_val.clone();
        v_c4_exp["cases"][3]["expected"]["whole_statement_carriage"] =
            serde_json::Value::String("INDETERMINATE".into());
        assert_rejected(&v_c4_exp, "rem_c4_exp");

        // 7. C5 falsified expected match (authenticating unprotected citation) rejected
        let mut v_c5_exp = base_val.clone();
        v_c5_exp["cases"][4]["expected"]["authenticated_selected_citation_match"] =
            serde_json::Value::String("MATCHES".into());
        assert_rejected(&v_c5_exp, "rem_c5_exp");

        // 8. C5 tampered unprotected citation digest (sig still verifies, digest mismatch rejected)
        let mut v_c5_unprot = base_val.clone();
        let art_dig = hex::decode(base_val["cited_artifact_sha256_hex"].as_str().unwrap()).unwrap();
        let mut c5_bytes = hex::decode(v_c5_unprot["cases"][4]["statement_hex"].as_str().unwrap()).unwrap();
        let pos = c5_bytes.windows(art_dig.len()).position(|w| w == art_dig.as_slice()).unwrap();
        c5_bytes[pos] ^= 0x01;
        v_c5_unprot["cases"][4]["statement_hex"] = serde_json::Value::String(hex::encode(c5_bytes));
        assert_rejected(&v_c5_unprot, "rem_c5_unprot_flip");

        // 9. C6 tampered protected citation digest (1-bit flip) rejected
        let mut v_c6_prot = base_val.clone();
        let mut c6_bytes = hex::decode(v_c6_prot["cases"][5]["statement_hex"].as_str().unwrap()).unwrap();
        let pos6 = c6_bytes.windows(art_dig.len()).position(|w| w == art_dig.as_slice()).unwrap();
        c6_bytes[pos6] ^= 0x01;
        v_c6_prot["cases"][5]["statement_hex"] = serde_json::Value::String(hex::encode(c6_bytes));
        assert_rejected(&v_c6_prot, "rem_c6_prot_flip");

        // 10. C6 falsified carriage (INDETERMINATE instead of CONFORMING) rejected
        let mut v_c6_exp = base_val.clone();
        v_c6_exp["cases"][5]["expected"]["whole_statement_carriage"] =
            serde_json::Value::String("INDETERMINATE".into());
        assert_rejected(&v_c6_exp, "rem_c6_exp");

        // 11. Non-private-use header label rejected
        let mut v_lbl = base_val.clone();
        v_lbl["profile_for_these_cases"]["citation_header_label"] = serde_json::json!(-100);
        assert_rejected(&v_lbl, "rem_bad_label");

        // 12. Colliding other_artifact == cited_artifact rejected
        let mut v_other = base_val.clone();
        v_other["other_artifact_utf8"] = base_val["cited_artifact_utf8"].clone();
        v_other["other_artifact_sha256_hex"] = base_val["cited_artifact_sha256_hex"].clone();
        assert_rejected(&v_other, "rem_same_other");

        // 13. Missing case (5 cases instead of 6) rejected
        let mut v_missing = base_val.clone();
        v_missing["cases"].as_array_mut().unwrap().pop();
        assert_rejected(&v_missing, "rem_missing_case");

        // 14. Malformed truncated CBOR in C4 rejected cleanly (zero panic)
        let mut v_trunc = base_val.clone();
        v_trunc["cases"][3]["statement_hex"] = serde_json::Value::String("d28443".into());
        assert_rejected(&v_trunc, "rem_trunc_cbor");
    }

    #[test]
    fn verify_placement_exclusive_followup_strict_passes_and_rejects_damaged_vectors() {
        let excl_path = Path::new(
            "../vectors/section_6_carrier_placement/carrier_placement_exclusive_followup.json",
        );
        let (failed, lines) = verify_placement_file(excl_path, true);
        assert_eq!(
            failed, 0,
            "expected strict exclusive-followup placement verification to pass: {lines:?}"
        );

        let base_val: serde_json::Value =
            serde_json::from_slice(&fs::read(excl_path).expect("read exclusive_followup"))
                .expect("json");

        let assert_rejected = |mutated: &serde_json::Value, tag: &str| {
            use std::io::Write as _;
            let payload = serde_json::to_vec(mutated).expect("ser");
            let mut created_path = None;
            for _ in 0..32 {
                let candidate = unique_tmp_path(tag);
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(mut f) => {
                        f.write_all(&payload).expect("write tmp");
                        created_path = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create exclusive tmp file failed: {e}"),
                }
            }
            let tmp = created_path.expect("allocated exclusive tmp file");
            let (f, _) = verify_placement_file(&tmp, true);
            let _ = fs::remove_file(&tmp);
            assert!(f > 0, "expected damaged exclusive_followup `{tag}` to be rejected");
        };

        // 1. C7 tampered signature rejected
        let mut v_c7 = base_val.clone();
        let mut c7_bytes = hex::decode(v_c7["cases"][0]["statement_hex"].as_str().unwrap()).unwrap();
        let last = c7_bytes.len() - 1;
        c7_bytes[last] ^= 0x01;
        v_c7["cases"][0]["statement_hex"] = serde_json::Value::String(hex::encode(c7_bytes));
        assert_rejected(&v_c7, "excl_c7_sig");

        // 2. C8 falsified as CONFORMING instead of NONCONFORMING_DUPLICATE_CARRIAGE rejected
        let mut v_c8 = base_val.clone();
        v_c8["cases"][1]["expected"]["whole_statement_carriage"] =
            serde_json::Value::String("CONFORMING".into());
        assert_rejected(&v_c8, "excl_c8_conf");

        // 3. C8b falsified as NONCONFORMING_DUPLICATE_CARRIAGE instead of NONCONFORMING_CONFLICTING_CARRIAGE rejected
        let mut v_c8b = base_val.clone();
        v_c8b["cases"][3]["expected"]["whole_statement_carriage"] =
            serde_json::Value::String("NONCONFORMING_DUPLICATE_CARRIAGE".into());
        assert_rejected(&v_c8b, "excl_c8b_dup");

        // 4. C8c falsified as CONFORMING instead of REJECTED_NONCANONICAL_CBOR rejected
        let mut v_c8c = base_val.clone();
        v_c8c["cases"][4]["expected"]["whole_statement_carriage"] =
            serde_json::Value::String("CONFORMING".into());
        assert_rejected(&v_c8c, "excl_c8c_conf");

        // 5. Missing/false deterministic_cbor_payloads in profile rejected
        let mut v_det = base_val.clone();
        v_det["profile_for_these_cases"]["deterministic_cbor_payloads"] = serde_json::json!(false);
        assert_rejected(&v_det, "excl_det_false");

        // 6. Non-private-use header label rejected
        let mut v_lbl = base_val.clone();
        v_lbl["profile_for_these_cases"]["citation_header_label"] = serde_json::json!(-100);
        assert_rejected(&v_lbl, "excl_bad_label");
    }
}
