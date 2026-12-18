//! PEM encode/decode compatible with Go's encoding/pem for the cases mkcert uses.

use base64::Engine;

pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decode the first PEM block. Skips leading garbage, like Go's pem.Decode.
pub fn decode(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines().peekable();
    // Find a BEGIN line.
    loop {
        let line = lines.next()?;
        let trimmed = line.trim_end_matches(['\r', ' ']);
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                let end_marker = format!("-----END {}-----", label);
                let mut b64 = String::new();
                let mut found_end = false;
                for l in lines.by_ref() {
                    let l = l.trim_end_matches(['\r', ' ']);
                    if l == end_marker {
                        found_end = true;
                        break;
                    }
                    if l.starts_with("-----END ") {
                        return None;
                    }
                    b64.push_str(l.trim());
                }
                if !found_end {
                    return None;
                }
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .ok()?;
                return Some((label.to_string(), der));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let der: Vec<u8> = (0..200u32).map(|i| (i * 7) as u8).collect();
        let pem = encode("CERTIFICATE", &der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        let (label, back) = decode(pem.as_bytes()).unwrap();
        assert_eq!(label, "CERTIFICATE");
        assert_eq!(back, der);
    }

    #[test]
    fn skips_leading_text() {
        let pem = format!("hello\n{}", encode("PRIVATE KEY", b"abc"));
        let (label, der) = decode(pem.as_bytes()).unwrap();
        assert_eq!(label, "PRIVATE KEY");
        assert_eq!(der, b"abc");
    }
}
