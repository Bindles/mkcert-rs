//! Minimal DER writer and reader. Only what X.509 certificates and CSRs need.

/// Append a DER length.
pub fn push_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let len_bytes = &bytes[first..];
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

/// Encode one TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Concatenate several TLVs.
pub fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &cat(parts))
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

pub fn octet_string(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

/// Bit string. `unused` is the number of unused bits in the last byte.
pub fn bit_string(unused: u8, b: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(b.len() + 1);
    c.push(unused);
    c.extend_from_slice(b);
    tlv(0x03, &c)
}

/// Encode a dotted OID (for example "2.5.29.15") as an OBJECT IDENTIFIER.
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|p| p.parse().expect("bad oid"))
        .collect();
    assert!(arcs.len() >= 2);
    let mut body = Vec::new();
    push_base128(&mut body, arcs[0] * 40 + arcs[1]);
    for &a in &arcs[2..] {
        push_base128(&mut body, a);
    }
    tlv(0x06, &body)
}

fn push_base128(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    let mut x = v;
    loop {
        tmp[n] = (x & 0x7F) as u8;
        n += 1;
        x >>= 7;
        if x == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let mut b = tmp[i];
        if i != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

/// DER INTEGER from unsigned big-endian bytes (minimal positive encoding).
pub fn integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    let mut body = bytes[i..].to_vec();
    if body.is_empty() {
        body.push(0);
    }
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

pub fn int_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return tlv(0x02, &[0]);
    }
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap();
    integer_unsigned(&b[first..])
}

fn is_printable(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b == b' '
        || (b'\''..=b')').contains(&b)
        || (b'*'..=b'+').contains(&b)
        || (b','..=b'/').contains(&b)
        || (b':'..=b'?').contains(&b)
}

/// Go's encoding/asn1 string rule: PrintableString when every byte is printable, else UTF8String.
pub fn directory_string(v: &str) -> Vec<u8> {
    if v.bytes().all(is_printable) {
        tlv(0x13, v.as_bytes())
    } else {
        tlv(0x0C, v.as_bytes())
    }
}

/// UTCTime for years 1950..2050, GeneralizedTime otherwise (RFC 5280).
pub fn time_der(dt: &chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    use chrono::Datelike;
    let year = dt.year();
    if (1950..2050).contains(&year) {
        tlv(0x17, dt.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        tlv(0x18, dt.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

/// Read one TLV at `pos`. Returns (tag, content, next_pos).
pub fn read_tlv(data: &[u8], pos: usize) -> Result<(u8, &[u8], usize), String> {
    if pos + 2 > data.len() {
        return Err("truncated DER".into());
    }
    let tag = data[pos];
    let first = data[pos + 1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 || pos + 2 + n > data.len() {
            return Err("bad DER length".into());
        }
        let mut l = 0usize;
        for &b in &data[pos + 2..pos + 2 + n] {
            l = (l << 8) | b as usize;
        }
        (l, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len).ok_or("DER length overflow")?;
    if end > data.len() {
        return Err("DER value past end".into());
    }
    Ok((tag, &data[start..end], end))
}

/// Read a TLV and return both its content and its full encoded bytes.
#[allow(clippy::type_complexity)]
pub fn read_tlv_full(data: &[u8], pos: usize) -> Result<(u8, &[u8], &[u8], usize), String> {
    let (tag, content, next) = read_tlv(data, pos)?;
    Ok((tag, content, &data[pos..next], next))
}

/// Iterate the children of a constructed value.
pub fn children(content: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        let (tag, c, next) = read_tlv(content, pos)?;
        out.push((tag, c));
        pos = next;
    }
    Ok(out)
}

/// Like `children`, but also returns each child's full encoded TLV bytes.
#[allow(clippy::type_complexity)]
pub fn children_raw(content: &[u8]) -> Result<Vec<(u8, &[u8], &[u8])>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        let (tag, c, raw, next) = read_tlv_full(content, pos)?;
        out.push((tag, c, raw));
        pos = next;
    }
    Ok(out)
}

/// Convert big-endian unsigned bytes to a decimal string (for serial numbers).
pub fn decimal_from_be_bytes(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_encoding() {
        assert_eq!(oid("2.5.29.15"), vec![0x06, 0x03, 0x55, 0x1D, 0x0F]);
        assert_eq!(
            oid("1.2.840.113549.1.1.11"),
            vec![
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B
            ]
        );
    }

    #[test]
    fn integer_padding() {
        assert_eq!(integer_unsigned(&[0x7F]), vec![0x02, 0x01, 0x7F]);
        assert_eq!(integer_unsigned(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(integer_unsigned(&[0x00, 0x01]), vec![0x02, 0x01, 0x01]);
    }

    #[test]
    fn decimal_conversion() {
        assert_eq!(decimal_from_be_bytes(&[0x01, 0x00]), "256");
        assert_eq!(decimal_from_be_bytes(&[0]), "0");
        assert_eq!(
            decimal_from_be_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]),
            "3735928559"
        );
    }

    #[test]
    fn roundtrip_read() {
        let v = seq(&[int_u64(5), octet_string(b"hi")]);
        let (tag, content, next) = read_tlv(&v, 0).unwrap();
        assert_eq!(tag, 0x30);
        assert_eq!(next, v.len());
        let kids = children(content).unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[0].0, 0x02);
        assert_eq!(kids[1].1, b"hi");
    }
}
