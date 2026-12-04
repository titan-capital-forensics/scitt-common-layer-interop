#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead};
use std::path::Path;
use std::process::ExitCode;

use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::Deserialize;
use serde_json::json;

use scitt_common_layer_verifier::cbor::CborValue;
use scitt_common_layer_verifier::cose::{
    map_get, open_sign1, sha256_bytes, sha256_hex, to_be_signed, ParsedSign1,
};

const ALG: i128 = 1;
const CWT_CLAIMS: i128 = 15;
const ISS: i128 = 1;
const SUB: i128 = 2;
const EDDSA: i128 = -8;
const REF: i128 = -70001;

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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: scitt-common-layer-verifier <verify <dir> [--allow-noncanonical] | inspect-batch [--allow-noncanonical] | verify-es256 <pem> <tbs_hex> <sig_hex>>");
        return ExitCode::from(2);
    }
    let strict = !args.iter().any(|a| a == "--allow-noncanonical");
    match args[1].as_str() {
        "verify" if args.len() >= 3 => cmd_verify(Path::new(&args[2]), strict),
        "inspect-batch" => cmd_inspect_batch(strict),
        "verify-es256" if args.len() >= 5 => {
            cmd_verify_es256(Path::new(&args[2]), &args[3], &args[4])
        }
        _ => ExitCode::from(2),
    }
}
