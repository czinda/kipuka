//! `multipart/core` payload encoding (RFC 8710).
//!
//! EST-coaps uses this container to return more than one representation in a
//! single response — notably `/skg`, where the server returns both the issued
//! certificate and the private key it generated (RFC 9148 §5.5).
//!
//! The encoding is a CBOR definite-length array alternating content-format
//! identifier and payload:
//!
//! ```text
//! [ cf1, h'payload1', cf2, h'payload2', ... ]
//! ```
//!
//! Only this fixed shape is needed, so it is encoded directly rather than
//! pulling in a CBOR codec.

/// Append a CBOR unsigned integer with major type 0.
fn push_uint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=23 => out.push(value as u8),
        24..=0xFF => out.extend_from_slice(&[0x18, value as u8]),
        0x100..=0xFFFF => {
            out.push(0x19);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(0x1A);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(0x1B);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Append a CBOR byte string with major type 2.
fn push_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u64;
    match len {
        0..=23 => out.push(0x40 | len as u8),
        24..=0xFF => out.extend_from_slice(&[0x58, len as u8]),
        0x100..=0xFFFF => {
            out.push(0x59);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(0x5A);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        _ => {
            out.push(0x5B);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    out.extend_from_slice(bytes);
}

/// Encode `(content_format, payload)` pairs as a `multipart/core` payload.
///
/// The response carrying this must set Content-Format to
/// [`crate::content_format::MULTIPART_CORE`] (62).
pub fn encode_multipart_core(parts: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();

    // Array header: two entries (format + payload) per part.
    let entries = (parts.len() * 2) as u64;
    match entries {
        0..=23 => out.push(0x80 | entries as u8),
        24..=0xFF => out.extend_from_slice(&[0x98, entries as u8]),
        _ => {
            out.push(0x99);
            out.extend_from_slice(&(entries as u16).to_be_bytes());
        }
    }

    for (format, payload) in parts {
        push_uint(&mut out, u64::from(*format));
        push_bstr(&mut out, payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_format::{APPLICATION_PKCS7_MIME_CERTS_ONLY, APPLICATION_PKCS8};

    #[test]
    fn encodes_an_empty_container() {
        assert_eq!(encode_multipart_core(&[]), vec![0x80]);
    }

    #[test]
    fn encodes_small_uint_and_bstr_inline() {
        // [ 1, h'AABB' ] -> array(2), uint 1, bstr(2)
        assert_eq!(
            encode_multipart_core(&[(1, &[0xAA, 0xBB])]),
            vec![0x82, 0x01, 0x42, 0xAA, 0xBB]
        );
    }

    /// EST-coaps content formats are all above 255, so they take the two-byte
    /// uint form; this pins that encoding.
    #[test]
    fn encodes_est_content_formats_as_two_byte_uints() {
        let encoded = encode_multipart_core(&[(APPLICATION_PKCS8, &[0x01])]);
        assert_eq!(encoded[0], 0x82, "array of two entries");
        assert_eq!(
            &encoded[1..4],
            &[0x19, 0x01, 0x1E],
            "286 must encode as 0x19 0x011E"
        );
        assert_eq!(&encoded[4..], &[0x41, 0x01], "bstr(1) with its byte");
    }

    #[test]
    fn selects_the_right_bstr_header_at_each_boundary() {
        for (len, expected_header) in [
            (23usize, vec![0x40 | 23u8]),
            (24, vec![0x58, 24]),
            (255, vec![0x58, 255]),
            (256, vec![0x59, 0x01, 0x00]),
            (65535, vec![0x59, 0xFF, 0xFF]),
            (65536, vec![0x5A, 0x00, 0x01, 0x00, 0x00]),
        ] {
            let payload = vec![0x5Au8; len];
            let encoded = encode_multipart_core(&[(1, &payload)]);
            let header = &encoded[2..2 + expected_header.len()];
            assert_eq!(header, &expected_header[..], "bstr header for len {len}");
            assert_eq!(
                encoded.len(),
                2 + expected_header.len() + len,
                "total length for len {len}"
            );
        }
    }

    #[test]
    fn round_trips_a_two_part_skg_payload() {
        let key = vec![0xA1u8; 300];
        let cert = vec![0xC2u8; 700];
        let encoded = encode_multipart_core(&[
            (APPLICATION_PKCS8, &key),
            (APPLICATION_PKCS7_MIME_CERTS_ONLY, &cert),
        ]);
        assert_eq!(encoded[0], 0x84, "four entries: two format/payload pairs");
        // uint 286, bstr(300), uint 281, bstr(700)
        assert_eq!(&encoded[1..4], &[0x19, 0x01, 0x1E]);
        assert_eq!(&encoded[4..7], &[0x59, 0x01, 0x2C]);
        let after_key = 7 + 300;
        assert_eq!(&encoded[after_key..after_key + 3], &[0x19, 0x01, 0x19]);
        assert_eq!(
            &encoded[after_key + 3..after_key + 6],
            &[0x59, 0x02, 0xBC]
        );
        assert_eq!(encoded.len(), after_key + 6 + 700);
    }
}
