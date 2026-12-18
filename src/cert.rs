//! X.509 certificate building and parsing for mkcert's CA and leaf certificates.
//! The extension set, order, DN encoding and validity rules follow upstream mkcert v1.4.4
//! and Go's crypto/x509.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use rand::RngCore;
use sha1::{Digest, Sha1};

use crate::der;
use crate::keys::Key;

pub const OID_KEY_USAGE: &str = "2.5.29.15";
pub const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
pub const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
pub const OID_SKI: &str = "2.5.29.14";
pub const OID_AKI: &str = "2.5.29.35";
pub const OID_SAN: &str = "2.5.29.17";

pub const EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
pub const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
pub const EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";

/// One name in the certificate SAN list, classified the way mkcert classifies names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanName {
    Dns(String),
    Email(String),
    Ip(IpAddr),
    Uri(String),
}

/// Parsed host name argument. Returns None when the name is none of IP, email or URL.
pub fn classify_non_hostname(name: &str) -> Option<SanName> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(SanName::Ip(ip));
    }
    if is_email(name) {
        return Some(SanName::Email(name.to_string()));
    }
    if is_uri(name) {
        return Some(SanName::Uri(name.to_string()));
    }
    None
}

/// Approximates Go's net/mail.ParseAddress(name) with Address == name check.
pub fn is_email(name: &str) -> bool {
    let Some((local, domain)) = name.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b));
    if !local_ok {
        return false;
    }
    if domain.starts_with('[') && domain.ends_with(']') {
        return domain[1..domain.len() - 1].parse::<IpAddr>().is_ok();
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Approximates Go's url.Parse check: Scheme != "" and Host != "".
pub fn is_uri(name: &str) -> bool {
    let Some(idx) = name.find(':') else {
        return false;
    };
    let scheme = &name[..idx];
    if scheme.is_empty() || !scheme.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return false;
    }
    let rest = &name[idx + 1..];
    let Some(after) = rest.strip_prefix("//") else {
        return false;
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.rsplit_once('@') {
        Some((_, h)) => h,
        None => authority,
    };
    if host.is_empty() {
        return false;
    }
    !name.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

/// mkcert hostname regexp: (?i)^(\*\.)?[0-9a-z_-]([0-9a-z._-]*[0-9a-z_-])?$
pub fn is_valid_hostname_ascii(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("*.").unwrap_or(&lower);
    let b = rest.as_bytes();
    if b.is_empty() {
        return false;
    }
    let ok_edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-';
    let ok_mid = |c: u8| ok_edge(c) || c == b'.';
    if !ok_edge(b[0]) || !ok_edge(*b.last().unwrap()) {
        return false;
    }
    if b.len() > 2 {
        return b[1..b.len() - 1].iter().all(|&c| ok_mid(c));
    }
    true
}

/// A parsed CA certificate plus optional key.
pub struct CaInfo {
    pub cert_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub serial_bytes: Vec<u8>,
    pub ski: Vec<u8>,
    pub key: Option<Key>,
}

/// Random 128-bit serial. Returns (unsigned bytes, DER INTEGER content bytes).
pub fn random_serial() -> (Vec<u8>, Vec<u8>) {
    let mut rng = rand::rngs::OsRng;
    let mut buf = [0u8; 16];
    loop {
        rng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            break;
        }
    }
    let first = buf.iter().position(|&b| b != 0).unwrap();
    let unsigned = buf[first..].to_vec();
    let mut int_content = unsigned.clone();
    if int_content[0] & 0x80 != 0 {
        int_content.insert(0, 0);
    }
    (unsigned, int_content)
}

pub fn sha1_of(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec()
}

/// Directory name with Organization, OrganizationalUnit and optional CommonName.
pub fn name_der(org: &str, ou: &str, cn: Option<&str>) -> Vec<u8> {
    let mut rdns = vec![rdn("2.5.4.10", org), rdn("2.5.4.11", ou)];
    if let Some(cn) = cn {
        rdns.push(rdn("2.5.4.3", cn));
    }
    der::seq(&rdns)
}

fn rdn(oid: &str, value: &str) -> Vec<u8> {
    der::set(&[der::seq(&[der::oid(oid), der::directory_string(value)])])
}

/// Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
pub fn extension(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der::oid(oid)];
    if critical {
        parts.push(der::boolean(true));
    }
    parts.push(der::octet_string(value));
    der::seq(&parts)
}

/// KeyUsage bit string from bit positions (0 = digitalSignature, 2 = keyEncipherment,
/// 5 = keyCertSign).
pub fn key_usage_der(bit_positions: &[u8]) -> Vec<u8> {
    let last = *bit_positions.iter().max().unwrap_or(&0);
    let mut byte = 0u8;
    for &p in bit_positions {
        byte |= 1 << (7 - p);
    }
    der::bit_string(7 - last, &[byte])
}

pub fn eku_extension(oids: &[&str]) -> Vec<u8> {
    let seq = der::seq(&oids.iter().map(|o| der::oid(o)).collect::<Vec<_>>());
    extension(OID_EXT_KEY_USAGE, false, &seq)
}

pub fn basic_constraints_ca_der() -> Vec<u8> {
    // SEQUENCE { cA TRUE, pathLenConstraint 0 }
    der::seq(&[der::boolean(true), der::int_u64(0)])
}

/// GeneralNames DER: dNSName, rfc822Name, iPAddress, uniformResourceIdentifier in that order,
/// matching Go's crypto/x509 marshalSANs.
pub fn san_extension(names: &[SanName]) -> Option<Vec<u8>> {
    let mut general_names: Vec<Vec<u8>> = Vec::new();
    for n in names {
        if let SanName::Dns(d) = n {
            general_names.push(der::tlv(0x82, d.as_bytes()));
        }
    }
    for n in names {
        if let SanName::Email(e) = n {
            general_names.push(der::tlv(0x81, e.as_bytes()));
        }
    }
    for n in names {
        if let SanName::Ip(ip) = n {
            let bytes: Vec<u8> = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => v4.octets().to_vec(),
                    None => v6.octets().to_vec(),
                },
            };
            general_names.push(der::tlv(0x87, &bytes));
        }
    }
    for n in names {
        if let SanName::Uri(u) = n {
            general_names.push(der::tlv(0x86, u.as_bytes()));
        }
    }
    if general_names.is_empty() {
        return None;
    }
    let seq = der::seq(&general_names);
    // Go marks SAN critical only when the subject is empty; mkcert always sets a subject.
    Some(extension(OID_SAN, false, &seq))
}

#[allow(clippy::too_many_arguments)]
fn assemble_and_sign(
    serial_int: &[u8],
    sig_alg: &[u8],
    issuer_der: &[u8],
    not_before: &DateTime<Utc>,
    not_after: &DateTime<Utc>,
    subject_der: &[u8],
    spki_der: &[u8],
    extensions: &[Vec<u8>],
    signer: &Key,
) -> Vec<u8> {
    let mut tbs_parts: Vec<Vec<u8>> = vec![
        der::tlv(0xA0, &der::int_u64(2)), // version v3
        der::tlv(0x02, serial_int),
        sig_alg.to_vec(),
        issuer_der.to_vec(),
        der::seq(&[der::time_der(not_before), der::time_der(not_after)]),
        subject_der.to_vec(),
        spki_der.to_vec(),
    ];
    if !extensions.is_empty() {
        tbs_parts.push(der::tlv(0xA3, &der::seq(extensions)));
    }
    let tbs = der::seq(&tbs_parts);
    let signature = signer.sign(&tbs);
    der::seq(&[tbs, sig_alg.to_vec(), der::bit_string(0, &signature)])
}

pub fn make_ca(user_and_hostname: &str, key: &Key, now: DateTime<Utc>) -> Vec<u8> {
    let (_serial_unsigned, serial_int) = random_serial();
    let subject = name_der(
        "mkcert development CA",
        user_and_hostname,
        Some(&format!("mkcert {}", user_and_hostname)),
    );
    let ski = sha1_of(&key.public_key_bits());
    let extensions = vec![
        extension(OID_KEY_USAGE, true, &key_usage_der(&[5])),
        extension(OID_BASIC_CONSTRAINTS, true, &basic_constraints_ca_der()),
        extension(OID_SKI, false, &der::octet_string(&ski)),
    ];
    let not_after = crate::timeutil::add_go_date(&now, 10, 0, 0);
    assemble_and_sign(
        &serial_int,
        &key.sig_alg_der(),
        &subject,
        &now,
        &not_after,
        &subject,
        &key.spki_der(),
        &extensions,
        key,
    )
}

/// Issue a leaf certificate for `names` signed by `ca`.
/// `cn_for_pkcs12` is hosts[0] when -pkcs12 is set (IIS needs the CN).
/// Returns (certificate DER, notAfter).
pub fn make_leaf(
    ca: &CaInfo,
    names: &[SanName],
    user_and_hostname: &str,
    key: &Key,
    client: bool,
    cn_for_pkcs12: Option<&str>,
    now: DateTime<Utc>,
) -> (Vec<u8>, DateTime<Utc>) {
    let (_serial_unsigned, serial_int) = random_serial();
    let subject = name_der(
        "mkcert development certificate",
        user_and_hostname,
        cn_for_pkcs12,
    );
    let mut eku: Vec<&str> = Vec::new();
    if client {
        eku.push(EKU_CLIENT_AUTH);
    }
    let has_server = names
        .iter()
        .any(|n| matches!(n, SanName::Dns(_) | SanName::Ip(_) | SanName::Uri(_)));
    if has_server {
        eku.push(EKU_SERVER_AUTH);
    }
    let has_email = names.iter().any(|n| matches!(n, SanName::Email(_)));
    if has_email {
        eku.push(EKU_EMAIL_PROTECTION);
    }
    let mut extensions = vec![extension(OID_KEY_USAGE, true, &key_usage_der(&[0, 2]))];
    if !eku.is_empty() {
        extensions.push(eku_extension(&eku));
    }
    if !ca.ski.is_empty() {
        extensions.push(extension(
            OID_AKI,
            false,
            &der::seq(&[der::tlv(0x80, &ca.ski)]),
        ));
    }
    if let Some(san) = san_extension(names) {
        extensions.push(san);
    }
    let not_after = crate::timeutil::add_go_date(&now, 2, 3, 0);
    let signer = ca.key.as_ref().expect("CA key");
    let cert = assemble_and_sign(
        &serial_int,
        &signer.sig_alg_der(),
        &ca.subject_der,
        &now,
        &not_after,
        &subject,
        &key.spki_der(),
        &extensions,
        signer,
    );
    (cert, not_after)
}

/// Build a certificate from a CSR: subject and public key come from the CSR, requested
/// extensions are appended after generated ones (CSR values win on the same OID).
#[allow(clippy::too_many_arguments)]
pub fn make_csr_cert(
    ca: &CaInfo,
    subject_der: &[u8],
    spki_der: &[u8],
    csr_extensions: &[Vec<u8>],
    requested_oids: &[String],
    csr_has_email: bool,
    client: bool,
    now: DateTime<Utc>,
) -> (Vec<u8>, DateTime<Utc>) {
    let (_serial_unsigned, serial_int) = random_serial();
    let has = |oid: &str| requested_oids.iter().any(|o| o == oid);
    let mut extensions: Vec<Vec<u8>> = Vec::new();
    if !has(OID_KEY_USAGE) {
        extensions.push(extension(OID_KEY_USAGE, true, &key_usage_der(&[0, 2])));
    }
    if !has(OID_EXT_KEY_USAGE) {
        let mut eku = vec![EKU_SERVER_AUTH];
        if client {
            eku.push(EKU_CLIENT_AUTH);
        }
        if csr_has_email {
            eku.push(EKU_EMAIL_PROTECTION);
        }
        extensions.push(eku_extension(&eku));
    }
    if !ca.ski.is_empty() && !has(OID_AKI) {
        extensions.push(extension(
            OID_AKI,
            false,
            &der::seq(&[der::tlv(0x80, &ca.ski)]),
        ));
    }
    // Go sets DNSNames=[CommonName] so a SAN exists even when the CSR asked for none.
    if !has(OID_SAN) {
        if let Some(cn) = subject_common_name(subject_der) {
            if let Some(san) = san_extension(&[SanName::Dns(cn)]) {
                extensions.push(san);
            }
        }
    }
    for ext in csr_extensions {
        extensions.push(ext.clone());
    }
    let not_after = crate::timeutil::add_go_date(&now, 2, 3, 0);
    let signer = ca.key.as_ref().expect("CA key");
    let cert = assemble_and_sign(
        &serial_int,
        &signer.sig_alg_der(),
        &ca.subject_der,
        &now,
        &not_after,
        subject_der,
        spki_der,
        &extensions,
        signer,
    );
    (cert, not_after)
}

/// Read the CommonName attribute from a raw subject Name TLV.
pub fn subject_common_name(subject_der: &[u8]) -> Option<String> {
    let (_, rdn_seq, _) = der::read_tlv(subject_der, 0).ok()?;
    for (_, set_content) in der::children(rdn_seq).ok()? {
        // set_content holds one AttributeTypeAndValue SEQUENCE (OID, value).
        for (_, atv_content) in der::children(set_content).ok()? {
            let parts = der::children(atv_content).ok()?;
            if parts.len() == 2 && oid_content_to_dotted(parts[0].1) == "2.5.4.3" {
                return Some(String::from_utf8_lossy(parts[1].1).to_string());
            }
        }
    }
    None
}

/// Parse a DER certificate for CA loading: returns (subject raw TLV, serial unsigned bytes,
/// SPI bits).
#[allow(clippy::type_complexity)]
pub fn parse_cert(der_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let (tag, outer, _) = der::read_tlv(der_bytes, 0)?;
    if tag != 0x30 {
        return Err("x509: malformed certificate".into());
    }
    let outer_kids = der::children(outer)?;
    if outer_kids.is_empty() || outer_kids[0].0 != 0x30 {
        return Err("x509: malformed certificate".into());
    }
    let tbs = outer_kids[0].1;
    let mut kids: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut p = 0usize;
    while p < tbs.len() {
        let (t, c, raw, next) = der::read_tlv_full(tbs, p)?;
        kids.push((t, c, raw));
        p = next;
    }
    let mut i = 0usize;
    if kids.first().map(|k| k.0) == Some(0xA0) {
        i += 1;
    }
    if kids.get(i).map(|k| k.0) != Some(0x02) {
        return Err("x509: malformed certificate".into());
    }
    let mut serial = kids[i].1.to_vec();
    i += 1;
    // signature algorithm, issuer, validity
    i += 3;
    let subject = kids.get(i).ok_or("x509: malformed certificate")?;
    let subject_raw = subject.2.to_vec();
    i += 1;
    let spki = kids.get(i).ok_or("x509: malformed certificate")?;
    let spki_kids = der::children(spki.1)?;
    let bitstr = spki_kids.get(1).ok_or("x509: malformed public key")?;
    if bitstr.1.is_empty() {
        return Err("x509: malformed public key".into());
    }
    let spki_bits = bitstr.1[1..].to_vec();
    while serial.len() > 1 && serial[0] == 0 {
        serial.remove(0);
    }
    Ok((subject_raw, serial, spki_bits))
}

/// Extract the SubjectKeyIdentifier extension value from a certificate, if present.
pub fn cert_ski_extension(der_bytes: &[u8]) -> Option<Vec<u8>> {
    let (tag, outer, _) = der::read_tlv(der_bytes, 0).ok()?;
    if tag != 0x30 {
        return None;
    }
    let outer_kids = der::children(outer).ok()?;
    let tbs = outer_kids.first()?.1;
    let mut p = 0usize;
    while p < tbs.len() {
        let (t, c, _raw, next) = der::read_tlv_full(tbs, p).ok()?;
        if t == 0xA3 {
            let kids = der::children(c).ok()?;
            let ext_list = kids.first()?.1;
            for (_, ext) in der::children(ext_list).ok()? {
                let parts = der::children(ext).ok()?;
                if parts.len() >= 2 && oid_content_to_dotted(parts[0].1) == OID_SKI {
                    return Some(parts.last()?.1.to_vec());
                }
            }
        }
        p = next;
    }
    None
}

pub fn oid_content_to_dotted(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let first = content[0] as u64;
    let mut parts = vec![(first / 40).to_string(), (first % 40).to_string()];
    let mut val: u64 = 0;
    for &b in &content[1..] {
        val = (val << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            parts.push(val.to_string());
            val = 0;
        }
    }
    parts.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_validation() {
        assert!(is_valid_hostname_ascii("example.org"));
        assert!(is_valid_hostname_ascii("*.example.com"));
        assert!(is_valid_hostname_ascii("LocalHost"));
        assert!(is_valid_hostname_ascii("a"));
        // The upstream regexp allows '-' and '_' at the edges and dots in the middle.
        assert!(is_valid_hostname_ascii("-example.org"));
        assert!(!is_valid_hostname_ascii("example.org."));
        assert!(!is_valid_hostname_ascii("exa mple.org"));
        assert!(!is_valid_hostname_ascii("*."));
        assert!(is_valid_hostname_ascii("*.a.b"));
        assert!(!is_valid_hostname_ascii("a.."));
        assert!(!is_valid_hostname_ascii(""));
    }

    #[test]
    fn classification() {
        assert_eq!(
            classify_non_hostname("127.0.0.1"),
            Some(SanName::Ip("127.0.0.1".parse().unwrap()))
        );
        assert_eq!(
            classify_non_hostname("::1"),
            Some(SanName::Ip("::1".parse().unwrap()))
        );
        assert_eq!(
            classify_non_hostname("user@example.com"),
            Some(SanName::Email("user@example.com".into()))
        );
        assert_eq!(
            classify_non_hostname("https://example.com/x"),
            Some(SanName::Uri("https://example.com/x".into()))
        );
        assert_eq!(classify_non_hostname("example.org"), None);
        assert_eq!(classify_non_hostname("*.example.org"), None);
        assert!(!is_email("user@@example.com"));
        assert!(!is_uri("example.org"));
    }

    #[test]
    fn key_usage_encoding_matches_go() {
        assert_eq!(key_usage_der(&[0, 2]), vec![0x03, 0x02, 0x05, 0xA0]);
        assert_eq!(key_usage_der(&[5]), vec![0x03, 0x02, 0x02, 0x04]);
    }

    #[test]
    fn san_order_and_ip_mapping() {
        let names = vec![
            SanName::Ip("127.0.0.1".parse().unwrap()),
            SanName::Dns("example.org".into()),
            SanName::Email("u@example.com".into()),
        ];
        let ext = san_extension(&names).unwrap();
        let (_, ext_content, _) = der::read_tlv(&ext, 0).unwrap();
        let parts = der::children(ext_content).unwrap();
        assert_eq!(parts.len(), 2); // OID, OCTET STRING (non-critical)
        let (_, value, _) = der::read_tlv(parts[1].1, 0).unwrap();
        let kids = der::children(value).unwrap();
        let tags: Vec<u8> = kids.iter().map(|k| k.0).collect();
        assert_eq!(tags, vec![0x82, 0x81, 0x87]);
    }

    #[test]
    fn subject_cn_roundtrip() {
        let dn = name_der("mkcert development certificate", "u@h", Some("example.org"));
        assert_eq!(subject_common_name(&dn).as_deref(), Some("example.org"));
    }
}
