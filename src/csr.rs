//! CSR parsing and signature verification (PKCS #10), done with a small DER reader.

use std::net::{Ipv4Addr, Ipv6Addr};

use rsa::BigUint;
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;

use crate::cert::{self, SanName};
use crate::der;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsrError {
    /// "failed to read the CSR: unexpected content" or wrong PEM type.
    BadPem(String),
    Parse(String),
    BadSignature(String),
}

pub struct CsrInfo {
    pub subject_der: Vec<u8>,
    pub common_name: Option<String>,
    pub spki_der: Vec<u8>,
    /// Raw Extension TLVs from the extensionRequest attribute, in CSR order.
    pub extensions: Vec<Vec<u8>>,
    pub extension_oids: Vec<String>,
    pub san_dns: Vec<String>,
    pub san_emails: Vec<String>,
    pub san_ips: Vec<String>,
    pub san_uris: Vec<String>,
}

impl CsrInfo {
    pub fn has_email(&self) -> bool {
        !self.san_emails.is_empty()
    }

    /// Names in the order Go's x509.ParseCertificate reports them.
    pub fn hosts_for_print(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        out.extend(self.san_dns.iter().cloned());
        out.extend(self.san_emails.iter().cloned());
        out.extend(self.san_ips.iter().cloned());
        out.extend(self.san_uris.iter().cloned());
        out
    }

    /// True when the CSR requested a SAN extension itself.
    pub fn has_san_extension(&self) -> bool {
        self.extension_oids.iter().any(|o| o == cert::OID_SAN)
    }
}

/// Full flow from PEM bytes to a verified CSR. Mirrors the error messages in mkcert's cert.go.
pub fn parse_csr_pem(pem_bytes: &[u8]) -> Result<CsrInfo, CsrError> {
    let Some((label, der_bytes)) = crate::pem::decode(pem_bytes) else {
        return Err(CsrError::BadPem("unexpected content".into()));
    };
    if label != "CERTIFICATE REQUEST" && label != "NEW CERTIFICATE REQUEST" {
        return Err(CsrError::BadPem(format!(
            "expected CERTIFICATE REQUEST, got {}",
            label
        )));
    }
    parse_csr_der(&der_bytes)
}

pub fn parse_csr_der(der_bytes: &[u8]) -> Result<CsrInfo, CsrError> {
    let err = |m: &str| CsrError::Parse(m.to_string());
    let (tag, outer, _) = der::read_tlv(der_bytes, 0).map_err(|_| err("asn1: structure error"))?;
    if tag != 0x30 {
        return Err(err("asn1: structure error"));
    }
    let kids = der::children_raw(outer).map_err(|_| err("asn1: structure error"))?;
    if kids.len() < 3 {
        return Err(err("asn1: structure error"));
    }
    let tbs_raw = kids[0].2;
    let tbs_content = kids[0].1;
    let sig_alg_content = kids[1].1;
    let sig_bits = kids[2].1;
    if sig_bits.is_empty() {
        return Err(err("asn1: structure error"));
    }
    let signature = &sig_bits[1..];

    let tbs_kids = der::children_raw(tbs_content).map_err(|_| err("asn1: structure error"))?;
    if tbs_kids.len() < 4 {
        return Err(err("asn1: structure error"));
    }
    // version INTEGER, subject Name, subjectPKInfo, attributes [0]
    let subject_raw = tbs_kids[1].2.to_vec();
    let spki_raw = tbs_kids[2].2.to_vec();
    let spki_content = tbs_kids[2].1;

    let spki_kids = der::children_raw(spki_content).map_err(|_| err("asn1: structure error"))?;
    if spki_kids.len() < 2 {
        return Err(err("asn1: structure error"));
    }
    let spki_alg_kids = der::children(spki_kids[0].1).map_err(|_| err("asn1: structure error"))?;
    if spki_alg_kids.is_empty() {
        return Err(err("asn1: structure error"));
    }
    let key_alg_oid = cert::oid_content_to_dotted(spki_alg_kids[0].1);
    let bits = spki_kids[1].1;
    if bits.is_empty() {
        return Err(err("asn1: structure error"));
    }
    let key_bits = &bits[1..];

    let sig_alg_kids = der::children(sig_alg_content).map_err(|_| err("asn1: structure error"))?;
    if sig_alg_kids.is_empty() {
        return Err(err("asn1: structure error"));
    }
    let sig_alg_oid = cert::oid_content_to_dotted(sig_alg_kids[0].1);

    verify_signature(&key_alg_oid, key_bits, &sig_alg_oid, signature, tbs_raw)
        .map_err(CsrError::BadSignature)?;

    // Attributes: optional [0] IMPLICIT SET OF Attribute.
    let mut extensions: Vec<Vec<u8>> = Vec::new();
    for (tag, content, _) in &tbs_kids[3..] {
        if *tag != 0xA0 {
            continue;
        }
        for (_, attr_content, _) in
            der::children_raw(content).map_err(|_| err("asn1: structure error"))?
        {
            let attr_parts =
                der::children(attr_content).map_err(|_| err("asn1: structure error"))?;
            if attr_parts.len() < 2 {
                continue;
            }
            if cert::oid_content_to_dotted(attr_parts[0].1) != "1.2.840.113549.1.9.14" {
                continue;
            }
            // values SET { SEQUENCE OF Extension }
            for (_, ext_seq) in
                der::children(attr_parts[1].1).map_err(|_| err("asn1: structure error"))?
            {
                for (t, _, raw) in
                    der::children_raw(ext_seq).map_err(|_| err("asn1: structure error"))?
                {
                    if t == 0x30 {
                        extensions.push(raw.to_vec());
                    }
                }
            }
        }
    }

    let mut info = CsrInfo {
        subject_der: subject_raw.clone(),
        common_name: cert::subject_common_name(&subject_raw),
        spki_der: spki_raw,
        extensions: extensions.clone(),
        extension_oids: Vec::new(),
        san_dns: Vec::new(),
        san_emails: Vec::new(),
        san_ips: Vec::new(),
        san_uris: Vec::new(),
    };
    for ext in &extensions {
        let (_, ext_content, _) =
            der::read_tlv(ext, 0).map_err(|_| err("asn1: structure error"))?;
        let parts = der::children(ext_content).map_err(|_| err("asn1: structure error"))?;
        if parts.len() < 2 {
            continue;
        }
        let oid = cert::oid_content_to_dotted(parts[0].1);
        info.extension_oids.push(oid.clone());
        if oid == cert::OID_SAN {
            let value = parts.last().unwrap().1;
            if let Ok((_, gn_seq, _)) = der::read_tlv(value, 0) {
                if let Ok(names) = der::children(gn_seq) {
                    for (tag, content) in names {
                        match tag {
                            0x82 => info
                                .san_dns
                                .push(String::from_utf8_lossy(content).to_string()),
                            0x81 => info
                                .san_emails
                                .push(String::from_utf8_lossy(content).to_string()),
                            0x86 => info
                                .san_uris
                                .push(String::from_utf8_lossy(content).to_string()),
                            0x87 => match content.len() {
                                4 => {
                                    let mut b = [0u8; 4];
                                    b.copy_from_slice(content);
                                    info.san_ips.push(Ipv4Addr::from(b).to_string());
                                }
                                16 => {
                                    let mut b = [0u8; 16];
                                    b.copy_from_slice(content);
                                    info.san_ips.push(Ipv6Addr::from(b).to_string());
                                }
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    Ok(info)
}

fn verify_signature(
    key_alg: &str,
    key_bits: &[u8],
    sig_alg: &str,
    signature: &[u8],
    tbs_raw: &[u8],
) -> Result<(), String> {
    if key_alg == "1.2.840.113549.1.1.1" {
        let rsa_err = "crypto/rsa: verification error".to_string();
        let (_, seq_content, _) = der::read_tlv(key_bits, 0).map_err(|_| rsa_err.clone())?;
        let parts = der::children(seq_content).map_err(|_| rsa_err.clone())?;
        if parts.len() < 2 {
            return Err(rsa_err);
        }
        let n = BigUint::from_bytes_be(strip_leading_zero(parts[0].1));
        let e = BigUint::from_bytes_be(strip_leading_zero(parts[1].1));
        let pubkey = rsa::RsaPublicKey::new(n, e).map_err(|_| rsa_err.clone())?;
        let rsa_sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| rsa_err.clone())?;
        let ok = match sig_alg {
            "1.2.840.113549.1.1.5" => rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(pubkey)
                .verify(tbs_raw, &rsa_sig)
                .is_ok(),
            "1.2.840.113549.1.1.11" => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pubkey)
                .verify(tbs_raw, &rsa_sig)
                .is_ok(),
            "1.2.840.113549.1.1.12" => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(pubkey)
                .verify(tbs_raw, &rsa_sig)
                .is_ok(),
            "1.2.840.113549.1.1.13" => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pubkey)
                .verify(tbs_raw, &rsa_sig)
                .is_ok(),
            _ => return Err(format!("x509: unsupported signature algorithm {}", sig_alg)),
        };
        if ok { Ok(()) } else { Err(rsa_err) }
    } else if key_alg == "1.2.840.10045.2.1" {
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bits)
            .map_err(|_| "x509: unsupported elliptic curve".to_string())?;
        let ecdsa_sig = p256::ecdsa::Signature::from_der(signature)
            .map_err(|_| "x509: ECDSA verification failure".to_string())?;
        let ok = match sig_alg {
            "1.2.840.10045.4.3.2" => vk.verify(tbs_raw, &ecdsa_sig).is_ok(),
            _ => return Err(format!("x509: unsupported signature algorithm {}", sig_alg)),
        };
        if ok {
            Ok(())
        } else {
            Err("x509: ECDSA verification failure".into())
        }
    } else {
        Err(format!(
            "x509: unsupported public key algorithm {}",
            key_alg
        ))
    }
}

fn strip_leading_zero(b: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 1 < b.len() && b[i] == 0 {
        i += 1;
    }
    &b[i..]
}

/// All names for a CSR, classified.
pub fn csr_san_names(info: &CsrInfo) -> Vec<SanName> {
    let mut out = Vec::new();
    for d in &info.san_dns {
        out.push(SanName::Dns(d.clone()));
    }
    for e in &info.san_emails {
        out.push(SanName::Email(e.clone()));
    }
    for ip in &info.san_ips {
        if let Ok(addr) = ip.parse() {
            out.push(SanName::Ip(addr));
        }
    }
    for u in &info.san_uris {
        out.push(SanName::Uri(u.clone()));
    }
    out
}
