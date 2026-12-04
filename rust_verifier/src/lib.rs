#![forbid(unsafe_code)]

pub mod cbor;
pub mod cose;

#[cfg(test)]
mod tests {
    use crate::cbor::{parse_cbor_exact, CborValue};
    use crate::cose::{open_sign1, sha256_hex, to_be_signed};

    #[test]
    fn rejects_two_byte_simple_below_32() {
        assert!(parse_cbor_exact(&[0xf8, 0x14], true).is_err());
        assert!(parse_cbor_exact(&[0xf8, 0x14], false).is_err());
    }

    #[test]
    fn rejects_duplicate_numeric_keys_and_large_u64_float() {
        // {1: "a", 1.0: "b"} -> 0xa2 0x01 0x61 0x61 0xf9 0x3c 0x00 0x61 0x62
        let data = [0xa2, 0x01, 0x61, 0x61, 0xf9, 0x3c, 0x00, 0x61, 0x62];
        assert!(parse_cbor_exact(&data, true).is_err());
        assert!(parse_cbor_exact(&data, false).is_err());

        // 18446744073709549568 as u64 and f64: a2 1b fffffffffffff800 00 fb 43efffffffffffff 01
        let big = hex::decode("a21bfffffffffffff80000fb43efffffffffffff01").unwrap();
        assert!(parse_cbor_exact(&big, true).is_err());
        assert!(parse_cbor_exact(&big, false).is_err());
    }

    #[test]
    fn rejects_out_of_order_map_keys_in_strict_mode() {
        // {34: 1, 33: 2}
        let data = [0xa2, 0x18, 0x22, 0x01, 0x18, 0x21, 0x02];
        assert!(parse_cbor_exact(&data, true).is_err());
        assert!(parse_cbor_exact(&data, false).is_ok());
    }

    #[test]
    fn rejects_non_shortest_floats_in_strict_mode() {
        // binary32 1.5 (fits exactly in binary16)
        let f32_one_half = [0xfa, 0x3f, 0xc0, 0x00, 0x00];
        assert!(parse_cbor_exact(&f32_one_half, true).is_err());
        assert!(parse_cbor_exact(&f32_one_half, false).is_ok());
    }

    #[test]
    fn rejects_indefinite_nested_chunk_and_strict_indef() {
        assert!(parse_cbor_exact(&[0x5f, 0x5f, 0xff, 0xff], false).is_err());
        assert!(parse_cbor_exact(&[0x9f, 0x01, 0xff], true).is_err());
        assert!(parse_cbor_exact(&[0x9f, 0x01, 0xff], false).is_ok());
    }

    #[test]
    fn rejects_deep_nesting_without_stack_overflow() {
        let mut deep = vec![0x81_u8; 10_000];
        deep.push(0x00);
        assert!(parse_cbor_exact(&deep, true).is_err());
        assert!(parse_cbor_exact(&deep, false).is_err());
    }

    #[test]
    fn rejects_non_minimal_int_and_tag_in_strict_mode() {
        assert!(parse_cbor_exact(&[0x18, 0x05], true).is_err());
        assert!(parse_cbor_exact(&[0x18, 0x05], false).is_ok());
        assert!(parse_cbor_exact(&[0xd8, 0x12, 0x00], true).is_err());
        assert!(parse_cbor_exact(&[0xd8, 0x12, 0x00], false).is_ok());
    }

    #[test]
    fn rejects_invalid_utf8_in_tstr() {
        assert!(parse_cbor_exact(&[0x62, 0xc0, 0xaf], true).is_err());
        assert!(parse_cbor_exact(&[0x63, 0xed, 0xa0, 0x80], true).is_err());
        assert!(parse_cbor_exact(&[0x61, 0x80], true).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert!(parse_cbor_exact(&[0x01, 0x00], true).is_err());
    }

    #[test]
    fn accepts_empty_protected_header_and_nil_payload() {
        let empty_prot = hex::decode("d28440a04040").unwrap();
        let parsed = open_sign1(&empty_prot, true).unwrap();
        assert!(parsed.protected.is_empty());
        assert!(parsed.protected_map.is_empty());

        let detached = hex::decode("d28443a10127a0f640").unwrap();
        let d_parsed = open_sign1(&detached, true).unwrap();
        assert!(d_parsed.payload.is_none());
    }

    #[test]
    fn raw_splice_vs_canonical_differs_on_nonminimal_tag() {
        let min_cose = vec![
            0xd2, 0x84, 0x43, 0xa1, 0x01, 0x27, 0xa0, 0x41, 0x01, 0x41, 0x02,
        ];
        let mut nonmin = vec![0xd8, 0x12, 0x84, 0x43, 0xa1, 0x01, 0x27];
        nonmin.extend_from_slice(&[0xa1, 0x3a, 0x00, 0x01, 0x11, 0x71, 0x62, 0x6f, 0x6b]);
        nonmin.extend_from_slice(&[0x41, 0x01, 0x41, 0x02]);

        let p_min = open_sign1(&min_cose, true).unwrap();
        let p_non = open_sign1(&nonmin, false).unwrap();
        assert!(open_sign1(&nonmin, true).is_err());
        assert_eq!(
            to_be_signed(&p_min.protected, p_min.payload.as_deref().unwrap(), b""),
            to_be_signed(&p_non.protected, p_non.payload.as_deref().unwrap(), b"")
        );
        assert_eq!(p_non.canonical_reencode_0xa0().unwrap(), min_cose);
        assert_ne!(
            sha256_hex(&p_non.raw_splice_0xa0().unwrap()),
            sha256_hex(&p_non.canonical_reencode_0xa0().unwrap())
        );
        assert!(matches!(p_min.protected_map[0].0, CborValue::Uint(1)));
    }
}
