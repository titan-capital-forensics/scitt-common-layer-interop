#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

use crate::cbor::{
    encode_bstr, encode_tstr, parse_cbor_exact, CborItem, CborValue, Malformed,
};

pub struct ParsedSign1 {
    pub tagged: bool,
    pub protected: Vec<u8>,
    pub payload: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub protected_map: Vec<(CborValue, CborValue)>,
    pub unprotected_span: (usize, usize),
    pub raw_bytes: Vec<u8>,
}

impl ParsedSign1 {
    pub fn raw_splice_0xa0(&self) -> Result<Vec<u8>, Malformed> {
        if !self.tagged {
            return Err(Malformed("raw_splice_0xa0 requires CBOR tag 18".into()));
        }
        let (u_start, u_end) = self.unprotected_span;
        let mut out = Vec::with_capacity(self.raw_bytes.len());
        out.extend_from_slice(&self.raw_bytes[..u_start]);
        out.push(0xa0);
        out.extend_from_slice(&self.raw_bytes[u_end..]);
        Ok(out)
    }

    pub fn canonical_reencode_0xa0(&self) -> Result<Vec<u8>, Malformed> {
        if !self.tagged {
            return Err(Malformed("canonical_reencode_0xa0 requires CBOR tag 18".into()));
        }
        let mut out = Vec::with_capacity(self.raw_bytes.len());
        out.push(0xd2);
        out.push(0x84);
        encode_bstr(&self.protected, &mut out);
        out.push(0xa0);
        match &self.payload {
            None => out.push(0xf6),
            Some(pl) => encode_bstr(pl, &mut out),
        }
        encode_bstr(&self.signature, &mut out);
        Ok(out)
    }
}

pub fn to_be_signed(protected: &[u8], payload: &[u8], external_aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + protected.len() + external_aad.len() + payload.len());
    out.push(0x84);
    encode_tstr("Signature1", &mut out);
    encode_bstr(protected, &mut out);
    encode_bstr(external_aad, &mut out);
    encode_bstr(payload, &mut out);
    out
}

pub fn open_sign1(raw: &[u8], strict: bool) -> Result<ParsedSign1, Malformed> {
    let root: CborItem = parse_cbor_exact(raw, strict)?;
    let (tagged, arr_item) = match &root.value {
        CborValue::Tag(tag, _) => {
            if *tag != 18 {
                return Err(Malformed(format!("tag {tag}, not 18 (COSE_Sign1)")));
            }
            let inner = root
                .tag_inner
                .as_ref()
                .ok_or_else(|| Malformed("missing tag inner".into()))?;
            (true, inner.as_ref())
        }
        _ => (false, &root),
    };

    if !matches!(arr_item.value, CborValue::Array(_)) || arr_item.children.len() != 4 {
        return Err(Malformed("a COSE_Sign1 is an array of four elements".into()));
    }

    let p_item = &arr_item.children[0];
    let u_item = &arr_item.children[1];
    let pl_item = &arr_item.children[2];
    let s_item = &arr_item.children[3];

    let protected = match &p_item.value {
        CborValue::Bstr(b) => b.clone(),
        _ => return Err(Malformed("the protected header is not a byte string".into())),
    };
    if !matches!(u_item.value, CborValue::Map(_)) {
        return Err(Malformed("the unprotected header is not a map".into()));
    }
    let payload = match &pl_item.value {
        CborValue::Bstr(b) => Some(b.clone()),
        CborValue::Null => None,
        _ => return Err(Malformed("the payload is not a byte string or nil".into())),
    };
    let signature = match &s_item.value {
        CborValue::Bstr(b) => b.clone(),
        _ => return Err(Malformed("the signature is not a byte string".into())),
    };

    let protected_map = if protected.is_empty() {
        Vec::new()
    } else {
        let p_root = parse_cbor_exact(&protected, strict)?;
        match p_root.value {
            CborValue::Map(m) => m,
            _ => return Err(Malformed("the protected header is not a map".into())),
        }
    };

    Ok(ParsedSign1 {
        tagged,
        protected,
        payload,
        signature,
        protected_map,
        unprotected_span: (u_item.start, u_item.end),
        raw_bytes: raw.to_vec(),
    })
}

pub fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

pub fn map_get(pairs: &[(CborValue, CborValue)], key: i128) -> Option<&CborValue> {
    for (k, v) in pairs {
        match k {
            CborValue::Uint(u) if i128::from(*u) == key => return Some(v),
            CborValue::Nint(n) if *n == key => return Some(v),
            _ => {}
        }
    }
    None
}
