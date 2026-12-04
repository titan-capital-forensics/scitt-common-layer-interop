#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

pub const MAX_ITEMS: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    Uint(u64),
    Nint(i128),
    Bstr(Vec<u8>),
    Tstr(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Bool(bool),
    Null,
    Simple(u8),
    Float(f64),
}

#[derive(Debug, Clone)]
pub struct CborItem {
    pub value: CborValue,
    pub start: usize,
    pub end: usize,
    pub children: Vec<CborItem>,
    pub tag_inner: Option<Box<CborItem>>,
}

#[derive(Debug, Clone)]
pub struct Malformed(pub String);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Malformed {}

fn read_uint(
    data: &[u8],
    pos: usize,
    info: u8,
    major: u8,
    strict: bool,
) -> Result<(Option<u64>, usize), Malformed> {
    if info < 24 {
        Ok((Some(u64::from(info)), pos))
    } else if info < 28 {
        let width = 1usize << (info - 24);
        if pos + width > data.len() {
            return Err(Malformed("truncated integer argument".into()));
        }
        let mut buf = [0u8; 8];
        buf[8 - width..].copy_from_slice(&data[pos..pos + width]);
        let val = u64::from_be_bytes(buf);
        if strict && major != 7 {
            let min_allowed: u64 = match width {
                1 => 24,
                2 => 256,
                4 => 65_536,
                8 => 1_u64 << 32,
                _ => 0,
            };
            if val < min_allowed {
                return Err(Malformed(format!(
                    "non-minimal integer encoding width={width} val={val} at byte {}",
                    pos - 1
                )));
            }
        }
        Ok((Some(val), pos + width))
    } else if info == 31 {
        if strict {
            return Err(Malformed(format!(
                "indefinite-length item rejected in strict mode at byte {}",
                pos - 1
            )));
        }
        Ok((None, pos))
    } else {
        Err(Malformed(format!(
            "reserved additional info {info} at byte {}",
            pos - 1
        )))
    }
}

fn decode_f16(raw: [u8; 2]) -> f64 {
    let bits = u16::from_be_bytes(raw);
    let sign = if (bits & 0x8000) != 0 { -1.0_f64 } else { 1.0_f64 };
    let exp = (bits >> 10) & 0x1f;
    let frac = bits & 0x03ff;
    if exp == 0 {
        if frac == 0 {
            sign * 0.0
        } else {
            sign * (f64::from(frac) / 1024.0) * 2.0_f64.powi(-14)
        }
    } else if exp == 31 {
        if frac == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        sign * (1.0 + f64::from(frac) / 1024.0) * 2.0_f64.powi(i32::from(exp) - 15)
    }
}

fn fits_f16_exact(val: f64) -> bool {
    if val.is_nan() {
        return false;
    }
    let sign = if val.is_sign_negative() { 0x8000_u16 } else { 0_u16 };
    let abs_v = val.abs();
    if abs_v == 0.0 {
        return true;
    }
    if abs_v.is_infinite() {
        return true;
    }
    // Check if binary32 bits roundtrip through binary16
    let f32_v = val as f32;
    if f64::from(f32_v) != val {
        return false;
    }
    let bits = f32_v.to_bits();
    let exp32 = ((bits >> 23) & 0xff) as i32 - 127;
    let mant32 = bits & 0x007f_ffff;
    let h_bits: u16 = if (-14..=15).contains(&exp32) {
        if (mant32 & 0x1fff) != 0 {
            return false;
        }
        let exp16 = ((exp32 + 15) as u16) << 10;
        let mant16 = (mant32 >> 13) as u16;
        sign | exp16 | mant16
    } else if (-24..-14).contains(&exp32) {
        let full_mant = 0x0080_0000_u32 | mant32;
        let shift = (-1 - exp32) as u32; // 14..=23
        if (full_mant & ((1_u32 << shift) - 1)) != 0 {
            return false;
        }
        let mant16 = (full_mant >> shift) as u16;
        if mant16 == 0 || mant16 > 0x03ff {
            return false;
        }
        sign | mant16
    } else {
        return false;
    };
    let roundtrip = decode_f16(h_bits.to_be_bytes());
    roundtrip == val && roundtrip.is_sign_negative() == val.is_sign_negative()
}

fn fits_f32_exact(val: f64) -> bool {
    if val.is_nan() {
        return false;
    }
    let f32_v = val as f32;
    let roundtrip = f64::from(f32_v);
    roundtrip == val && roundtrip.is_sign_negative() == val.is_sign_negative()
}

fn key_equiv_repr(val: &CborValue) -> String {
    match val {
        CborValue::Bool(b) => format!("num:{}", if *b { 1 } else { 0 }),
        CborValue::Uint(u) => format!("num:{u}"),
        CborValue::Nint(n) => format!("num:{n}"),
        CborValue::Float(f) => {
            if f.is_nan() {
                format!("nan:{:016x}", f.to_bits())
            } else if *f == 0.0 {
                "num:0".into()
            } else if f.fract() == 0.0
                && *f >= -18_446_744_073_709_551_616.0_f64
                && *f < 18_446_744_073_709_551_616.0_f64
            {
                format!("num:{}", *f as i128)
            } else {
                format!("float:{:016x}", f.to_bits())
            }
        }
        CborValue::Bstr(b) => format!("bstr:{}", hex::encode(b)),
        CborValue::Tstr(s) => format!("tstr:{s}"),
        CborValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(key_equiv_repr).collect();
            format!("arr:[{}]", parts.join(","))
        }
        CborValue::Map(pairs) => {
            let mut parts: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{}=>{}", key_equiv_repr(k), key_equiv_repr(v)))
                .collect();
            parts.sort();
            format!("map:{{{}}}", parts.join(","))
        }
        CborValue::Tag(t, inner) => format!("tag:{t}:{}", key_equiv_repr(inner)),
        CborValue::Null => "null".into(),
        CborValue::Simple(s) => format!("simple:{s}"),
    }
}

pub fn parse_cbor_item(
    data: &[u8],
    pos: usize,
    depth: usize,
    strict: bool,
) -> Result<CborItem, Malformed> {
    if depth > 16 || pos >= data.len() {
        return Err(Malformed("truncated or nested too deeply".into()));
    }
    let start = pos;
    let head = data[pos];
    let major = head >> 5;
    let info = head & 31;
    let mut pos = pos + 1;

    if info == 31 && !matches!(major, 2..=5) {
        return Err(Malformed(format!(
            "indefinite length not allowed for major type {major} at byte {start}"
        )));
    }

    let (arg, next_pos) = read_uint(data, pos, info, major, strict)?;
    pos = next_pos;

    match major {
        0 => {
            let u = arg.ok_or_else(|| Malformed("unexpected indefinite uint".into()))?;
            Ok(CborItem {
                value: CborValue::Uint(u),
                start,
                end: pos,
                children: Vec::new(),
                tag_inner: None,
            })
        }
        1 => {
            let u = arg.ok_or_else(|| Malformed("unexpected indefinite nint".into()))?;
            let n = -1_i128 - i128::from(u);
            Ok(CborItem {
                value: CborValue::Nint(n),
                start,
                end: pos,
                children: Vec::new(),
                tag_inner: None,
            })
        }
        2 | 3 => {
            let joined = match arg {
                None => {
                    let mut out = Vec::new();
                    let mut chunk_count = 0usize;
                    loop {
                        if chunk_count >= MAX_ITEMS {
                            return Err(Malformed("indefinite string exceeds item limit".into()));
                        }
                        if pos >= data.len() {
                            return Err(Malformed("unterminated indefinite byte/text string".into()));
                        }
                        if data[pos] == 0xff {
                            pos += 1;
                            break;
                        }
                        let c_major = data[pos] >> 5;
                        let c_info = data[pos] & 31;
                        if c_major != major || c_info == 31 {
                            return Err(Malformed(format!(
                                "invalid chunk inside indefinite string at byte {pos}"
                            )));
                        }
                        let chunk = parse_cbor_item(data, pos, depth + 1, strict)?;
                        match chunk.value {
                            CborValue::Bstr(b) if major == 2 => out.extend_from_slice(&b),
                            CborValue::Tstr(s) if major == 3 => out.extend_from_slice(s.as_bytes()),
                            _ => return Err(Malformed("unexpected chunk type".into())),
                        }
                        pos = chunk.end;
                        chunk_count += 1;
                    }
                    out
                }
                Some(len_u64) => {
                    let len = usize::try_from(len_u64)
                        .map_err(|_| Malformed("length overflows usize".into()))?;
                    if pos.checked_add(len).is_none_or(|end| end > data.len()) {
                        return Err(Malformed("truncated byte/text string".into()));
                    }
                    let slice = data[pos..pos + len].to_vec();
                    pos += len;
                    slice
                }
            };
            let value = if major == 3 {
                let s = String::from_utf8(joined)
                    .map_err(|e| Malformed(format!("invalid UTF-8 in text string: {e}")))?;
                CborValue::Tstr(s)
            } else {
                CborValue::Bstr(joined)
            };
            Ok(CborItem {
                value,
                start,
                end: pos,
                children: Vec::new(),
                tag_inner: None,
            })
        }
        4 => {
            let mut children = Vec::new();
            let mut vals = Vec::new();
            match arg {
                None => loop {
                    if children.len() >= MAX_ITEMS {
                        return Err(Malformed("array exceeds item limit".into()));
                    }
                    if pos >= data.len() {
                        return Err(Malformed("unterminated indefinite array".into()));
                    }
                    if data[pos] == 0xff {
                        pos += 1;
                        break;
                    }
                    let child = parse_cbor_item(data, pos, depth + 1, strict)?;
                    pos = child.end;
                    vals.push(child.value.clone());
                    children.push(child);
                },
                Some(count) => {
                    if count > MAX_ITEMS as u64 {
                        return Err(Malformed("array exceeds item limit".into()));
                    }
                    for _ in 0..count {
                        let child = parse_cbor_item(data, pos, depth + 1, strict)?;
                        pos = child.end;
                        vals.push(child.value.clone());
                        children.push(child);
                    }
                }
            }
            Ok(CborItem {
                value: CborValue::Array(vals),
                start,
                end: pos,
                children,
                tag_inner: None,
            })
        }
        5 => {
            let mut pairs = Vec::new();
            let mut children = Vec::new();
            let mut seen_exact: HashSet<Vec<u8>> = HashSet::new();
            let mut seen_equiv: HashSet<String> = HashSet::new();
            let mut prev_k_raw: Option<Vec<u8>> = None;
            let mut count = 0_u64;
            if let Some(target) = arg {
                if target > MAX_ITEMS as u64 {
                    return Err(Malformed("map exceeds item limit".into()));
                }
            }
            loop {
                match arg {
                    None => {
                        if count >= MAX_ITEMS as u64 {
                            return Err(Malformed("map exceeds item limit".into()));
                        }
                        if pos >= data.len() {
                            return Err(Malformed("unterminated indefinite map".into()));
                        }
                        if data[pos] == 0xff {
                            pos += 1;
                            break;
                        }
                    }
                    Some(target) => {
                        if count >= target {
                            break;
                        }
                    }
                }
                let k_item = parse_cbor_item(data, pos, depth + 1, strict)?;
                if matches!(k_item.value, CborValue::Array(_) | CborValue::Map(_)) {
                    return Err(Malformed("unhashable map key".into()));
                }
                let k_raw = data[k_item.start..k_item.end].to_vec();
                let k_eq = key_equiv_repr(&k_item.value);
                if !seen_exact.insert(k_raw.clone()) || !seen_equiv.insert(k_eq) {
                    return Err(Malformed("duplicate map key".into()));
                }
                if strict {
                    if let Some(prev) = &prev_k_raw {
                        if !(prev.as_slice() < k_raw.as_slice()) {
                            return Err(Malformed(
                                "out-of-order map key in strict mode (RFC 8949 §4.2.1)".into(),
                            ));
                        }
                    }
                }
                prev_k_raw = Some(k_raw);
                let v_item = parse_cbor_item(data, k_item.end, depth + 1, strict)?;
                pos = v_item.end;
                pairs.push((k_item.value.clone(), v_item.value.clone()));
                children.push(k_item);
                children.push(v_item);
                count += 1;
            }
            Ok(CborItem {
                value: CborValue::Map(pairs),
                start,
                end: pos,
                children,
                tag_inner: None,
            })
        }
        6 => {
            let tag = arg.ok_or_else(|| Malformed("indefinite tag".into()))?;
            let inner = parse_cbor_item(data, pos, depth + 1, strict)?;
            let end = inner.end;
            let val = CborValue::Tag(tag, Box::new(inner.value.clone()));
            Ok(CborItem {
                value: val,
                start,
                end,
                children: Vec::new(),
                tag_inner: Some(Box::new(inner)),
            })
        }
        7 => {
            let value = match info {
                0..=19 => CborValue::Simple(info),
                20 => CborValue::Bool(false),
                21 => CborValue::Bool(true),
                22 => CborValue::Null,
                23 => CborValue::Simple(23),
                24 => {
                    let s = arg.ok_or_else(|| Malformed("missing simple arg".into()))?;
                    if s < 32 {
                        return Err(Malformed(format!(
                            "simple value {s} below 32 in two-byte form at byte {start}"
                        )));
                    }
                    CborValue::Simple(s as u8)
                }
                25 => {
                    let raw2 = [data[start + 1], data[start + 2]];
                    let val16 = decode_f16(raw2);
                    if strict && val16.is_nan() && raw2 != [0x7e, 0x00] {
                        return Err(Malformed(
                            "non-canonical NaN in strict mode (RFC 8949 §4.2.1)".into(),
                        ));
                    }
                    CborValue::Float(val16)
                }
                26 => {
                    let b: [u8; 4] = data[start + 1..pos]
                        .try_into()
                        .map_err(|_| Malformed("truncated f32".into()))?;
                    let val32 = f64::from(f32::from_be_bytes(b));
                    if strict && (val32.is_nan() || fits_f16_exact(val32)) {
                        return Err(Malformed(
                            "non-shortest binary32 float in strict mode (RFC 8949 §4.2.1)".into(),
                        ));
                    }
                    CborValue::Float(val32)
                }
                27 => {
                    let b: [u8; 8] = data[start + 1..pos]
                        .try_into()
                        .map_err(|_| Malformed("truncated f64".into()))?;
                    let val64 = f64::from_be_bytes(b);
                    if strict && (val64.is_nan() || fits_f32_exact(val64)) {
                        return Err(Malformed(
                            "non-shortest binary64 float in strict mode (RFC 8949 §4.2.1)".into(),
                        ));
                    }
                    CborValue::Float(val64)
                }
                _ => return Err(Malformed(format!("invalid major 7 info {info} at byte {start}"))),
            };
            Ok(CborItem {
                value,
                start,
                end: pos,
                children: Vec::new(),
                tag_inner: None,
            })
        }
        _ => unreachable!(),
    }
}

pub fn parse_cbor_exact(data: &[u8], strict: bool) -> Result<CborItem, Malformed> {
    let item = parse_cbor_item(data, 0, 0, strict)?;
    if item.end != data.len() {
        return Err(Malformed(format!(
            "{} trailing byte(s) after CBOR item",
            data.len() - item.end
        )));
    }
    Ok(item)
}

pub fn encode_uint_head(major: u8, n: u64, out: &mut Vec<u8>) {
    if n < 24 {
        out.push((major << 5) | (n as u8));
    } else if n <= u64::from(u8::MAX) {
        out.push((major << 5) | 24);
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push((major << 5) | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push((major << 5) | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push((major << 5) | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn encode_bstr(data: &[u8], out: &mut Vec<u8>) {
    encode_uint_head(2, data.len() as u64, out);
    out.extend_from_slice(data);
}

pub fn encode_tstr(s: &str, out: &mut Vec<u8>) {
    encode_uint_head(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}
