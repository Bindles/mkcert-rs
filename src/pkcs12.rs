//! PKCS #12 (PFX) encoder matching software.sslmate.com/src/go-pkcs12 Encode (v0.2.0)
//! as used by mkcert -pkcs12: legacy mode (PBE-SHA1-40RC2-CBC for certificates and
//! PBE-SHA1-3DES-CBC for the key), password "changeit", SHA-1 MAC.
//!
//! Everything here is pure Rust: RC2 (RFC 2268), 3DES-CBC via the `des` crate,
//! the PKCS #12 KDF (RFC 7292 B.2) and HMAC-SHA1.

use cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use des::TdesEde3;
use rand::RngCore;
use sha1::{Digest, Sha1};

use crate::der;

// ---------------------------------------------------------------- RC2 (RFC 2268)

const PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

fn rc2_expand_key(key: &[u8], effective_bits: usize) -> [u16; 64] {
    let mut l = [0u8; 128];
    let n = key.len().min(128);
    l[..n].copy_from_slice(&key[..n]);
    let t8 = effective_bits.div_ceil(8).max(1);
    let tm: u8 = if 8 * t8 >= effective_bits + 8 {
        0
    } else {
        (0xFFu16 >> (8 * t8 - effective_bits).min(8)) as u8
    };
    // The table expansion starts at the key length (Go's expandKey uses len(key), not t8).
    for i in n..128 {
        l[i] = PITABLE[(l[i - 1] as usize + l[i - n] as usize) & 0xFF];
    }
    l[128 - t8] = PITABLE[(l[128 - t8] & tm) as usize];
    for i in (0..=127 - t8).rev() {
        l[i] = PITABLE[(l[i + 1] ^ l[i + t8]) as usize];
    }
    let mut k = [0u16; 64];
    for i in 0..64 {
        k[i] = (l[2 * i] as u16) | ((l[2 * i + 1] as u16) << 8);
    }
    k
}

fn rc2_mix(r: &mut [u16; 4], k: &[u16; 64], j: &mut usize) {
    r[0] = r[0]
        .wrapping_add(k[*j])
        .wrapping_add(r[3] & r[2])
        .wrapping_add(!r[3] & r[1])
        .rotate_left(1);
    *j += 1;
    r[1] = r[1]
        .wrapping_add(k[*j])
        .wrapping_add(r[0] & r[3])
        .wrapping_add(!r[0] & r[2])
        .rotate_left(2);
    *j += 1;
    r[2] = r[2]
        .wrapping_add(k[*j])
        .wrapping_add(r[1] & r[0])
        .wrapping_add(!r[1] & r[3])
        .rotate_left(3);
    *j += 1;
    r[3] = r[3]
        .wrapping_add(k[*j])
        .wrapping_add(r[2] & r[1])
        .wrapping_add(!r[2] & r[0])
        .rotate_left(5);
    *j += 1;
}

fn rc2_mash(r: &mut [u16; 4], k: &[u16; 64]) {
    r[0] = r[0].wrapping_add(k[(r[3] & 63) as usize]);
    r[1] = r[1].wrapping_add(k[(r[0] & 63) as usize]);
    r[2] = r[2].wrapping_add(k[(r[1] & 63) as usize]);
    r[3] = r[3].wrapping_add(k[(r[2] & 63) as usize]);
}

fn rc2_encrypt_block(key: &[u8], effective_bits: usize, block: [u8; 8]) -> [u8; 8] {
    let k = rc2_expand_key(key, effective_bits);
    let mut r = [0u16; 4];
    for i in 0..4 {
        r[i] = (block[2 * i] as u16) | ((block[2 * i + 1] as u16) << 8);
    }
    let mut j = 0usize;
    // 5 mixing rounds, mash, 6 mixing rounds, mash, 5 mixing rounds (RFC 2268).
    while j <= 16 {
        rc2_mix(&mut r, &k, &mut j);
    }
    rc2_mash(&mut r, &k);
    while j <= 40 {
        rc2_mix(&mut r, &k, &mut j);
    }
    rc2_mash(&mut r, &k);
    while j <= 60 {
        rc2_mix(&mut r, &k, &mut j);
    }
    let mut out = [0u8; 8];
    for i in 0..4 {
        out[2 * i] = r[i] as u8;
        out[2 * i + 1] = (r[i] >> 8) as u8;
    }
    out
}

// ---------------------------------------------------------------- KDF (RFC 7292 B.2)

fn fill_with_repeats(pattern: &[u8], v: usize) -> Vec<u8> {
    if pattern.is_empty() {
        return Vec::new();
    }
    let out_len = v * pattern.len().div_ceil(v);
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        out.extend_from_slice(pattern);
    }
    out.truncate(out_len);
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

/// PKCS #12 key derivation with SHA-1 (u = 20, v = 64).
pub fn pkcs12_kdf(
    id: u8,
    salt: &[u8],
    password_bmp: &[u8],
    iterations: usize,
    size: usize,
) -> Vec<u8> {
    let u = 20usize;
    let v = 64usize;
    let d = vec![id; v];
    let s = fill_with_repeats(salt, v);
    let p = fill_with_repeats(password_bmp, v);
    let mut i_buf: Vec<u8> = Vec::with_capacity(s.len() + p.len());
    i_buf.extend_from_slice(&s);
    i_buf.extend_from_slice(&p);
    let c = size.div_ceil(u);
    let mut out = vec![0u8; c * u];
    for i in 0..c {
        let mut input = Vec::with_capacity(v + i_buf.len());
        input.extend_from_slice(&d);
        input.extend_from_slice(&i_buf);
        let mut a = sha1(&input);
        for _ in 1..iterations {
            a = sha1(&a);
        }
        out[i * u..(i + 1) * u].copy_from_slice(&a);
        if i + 1 < c {
            let mut b = vec![0u8; v];
            for (idx, slot) in b.iter_mut().enumerate() {
                *slot = a[idx % u];
            }
            // I_j = (I_j + B + 1) mod 2^v for each v-byte block, big-endian.
            for chunk in i_buf.chunks_mut(v) {
                let mut carry: u16 = 1;
                for pos in (0..v).rev() {
                    let sum = chunk[pos] as u16 + b[pos] as u16 + carry;
                    chunk[pos] = sum as u8;
                    carry = sum >> 8;
                }
            }
        }
    }
    out.truncate(size);
    out
}

/// Password as BMPString with a zero terminator, the encoding legacy PKCS #12 PBE expects.
pub fn bmp_password(password: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in password.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 {
        sha1(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha1(&outer).to_vec()
}

// ---------------------------------------------------------------- block ciphers in CBC mode

fn cbc_pkcs7_encrypt(
    encrypt_block: &dyn Fn([u8; 8]) -> [u8; 8],
    iv: &[u8; 8],
    data: &[u8],
) -> Vec<u8> {
    let pad = 8 - (data.len() % 8);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks(8) {
        let mut block = [0u8; 8];
        for i in 0..8 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = encrypt_block(block);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

fn tdes3_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = TdesEde3::new_from_slice(key).expect("24-byte 3DES key");
    let iv_arr: [u8; 8] = iv.try_into().expect("8-byte IV");
    let f = |block: [u8; 8]| -> [u8; 8] {
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        let mut out = [0u8; 8];
        out.copy_from_slice(&ga);
        out
    };
    cbc_pkcs7_encrypt(&f, &iv_arr, data)
}

fn rc2_cbc_encrypt(key: &[u8], effective_bits: usize, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let iv_arr: [u8; 8] = iv.try_into().expect("8-byte IV");
    let f = |block: [u8; 8]| -> [u8; 8] { rc2_encrypt_block(key, effective_bits, block) };
    cbc_pkcs7_encrypt(&f, &iv_arr, data)
}

// ---------------------------------------------------------------- PFX assembly

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_PBE_3DES: &str = "1.2.840.113549.1.12.1.3";
const OID_PBE_RC2_40: &str = "1.2.840.113549.1.12.1.6";
const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_X509_CERT: &str = "1.2.840.113549.1.9.22.1";
const OID_LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";

struct Rand {
    rng: rand::rngs::OsRng,
}

impl Rand {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        self.rng.fill_bytes(&mut b);
        b
    }
}

fn alg_id(oid: &str, salt: &[u8], iterations: u64) -> Vec<u8> {
    let params = der::seq(&[der::octet_string(salt), der::int_u64(iterations)]);
    der::seq(&[der::oid(oid), params])
}

fn content_info(content_type: &str, inner: &[u8]) -> Vec<u8> {
    der::seq(&[der::oid(content_type), der::tlv(0xA0, inner)])
}

fn local_key_id_attr(cert_der: &[u8]) -> Vec<u8> {
    let fp = sha1(cert_der);
    der::set(&[der::seq(&[
        der::oid(OID_LOCAL_KEY_ID),
        der::set(&[der::octet_string(&fp)]),
    ])])
}

/// Encode a PFX file. `pkcs8_der` is the leaf private key in PKCS#8 form.
pub fn encode(
    pkcs8_der: &[u8],
    leaf_cert_der: &[u8],
    ca_cert_der: &[u8],
    password: &str,
) -> Vec<u8> {
    let mut rng = Rand::new();
    let pwd = bmp_password(password);

    // SafeContents #1 (certificates), encrypted with 40-bit RC2.
    let cert_bag = |cert: &[u8], attrs: Option<Vec<u8>>| -> Vec<u8> {
        let bag = der::seq(&[
            der::oid(OID_X509_CERT),
            der::tlv(0xA0, &der::octet_string(cert)),
        ]);
        let mut parts = vec![der::oid(OID_CERT_BAG), der::tlv(0xA0, &bag)];
        if let Some(a) = attrs {
            parts.push(a);
        }
        der::seq(&parts)
    };
    let cert_safe_contents = der::seq(&[
        cert_bag(leaf_cert_der, Some(local_key_id_attr(leaf_cert_der))),
        cert_bag(ca_cert_der, None),
    ]);

    let rc2_salt = rng.bytes(8);
    let rc2_key = pkcs12_kdf(1, &rc2_salt, &pwd, 2048, 5);
    let rc2_iv = pkcs12_kdf(2, &rc2_salt, &pwd, 2048, 8);
    let rc2_ciphertext = rc2_cbc_encrypt(&rc2_key, 40, &rc2_iv, &cert_safe_contents);
    let enc_content_info = der::seq(&[
        der::oid(OID_DATA),
        alg_id(OID_PBE_RC2_40, &rc2_salt, 2048),
        der::tlv(0x80, &rc2_ciphertext),
    ]);
    let encrypted_data = der::seq(&[der::int_u64(0), enc_content_info]);
    let ci_certs = content_info(OID_ENCRYPTED_DATA, &encrypted_data);

    // SafeContents #2 (shrouded key), unencrypted container with a 3DES-encrypted PKCS#8 key.
    let key_salt = rng.bytes(8);
    let key_key = pkcs12_kdf(1, &key_salt, &pwd, 2048, 24);
    let key_iv = pkcs12_kdf(2, &key_salt, &pwd, 2048, 8);
    let key_ciphertext = tdes3_cbc_encrypt(&key_key, &key_iv, pkcs8_der);
    let encrypted_private_key_info = der::seq(&[
        alg_id(OID_PBE_3DES, &key_salt, 2048),
        der::octet_string(&key_ciphertext),
    ]);
    let key_bag = der::seq(&[
        der::oid(OID_KEY_BAG),
        der::tlv(0xA0, &encrypted_private_key_info),
        local_key_id_attr(leaf_cert_der),
    ]);
    let key_safe_contents = der::seq(&[key_bag]);
    let ci_key = content_info(OID_DATA, &der::octet_string(&key_safe_contents));

    let authenticated_safe = der::seq(&[ci_certs, ci_key]);

    // SHA-1 MAC over the DER of AuthenticatedSafe.
    let mac_salt = rng.bytes(8);
    let mac_key = pkcs12_kdf(3, &mac_salt, &pwd, 1, 20);
    let mac = hmac_sha1(&mac_key, &authenticated_safe);
    let digest_info = der::seq(&[der::seq(&[der::oid(OID_SHA1)]), der::octet_string(&mac)]);
    let mac_data = der::seq(&[digest_info, der::octet_string(&mac_salt), der::int_u64(1)]);

    let auth_safe = content_info(OID_DATA, &der::octet_string(&authenticated_safe));
    der::seq(&[der::int_u64(3), auth_safe, mac_data])
}

impl Rand {
    fn new() -> Self {
        Rand {
            rng: rand::rngs::OsRng,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rc2_rfc2268_test_vectors() {
        // RFC 2268, section 5 test vectors.
        let cases: [(&str, usize, &str, &str); 5] = [
            (
                "0000000000000000",
                63,
                "0000000000000000",
                "ebb773f993278eff",
            ),
            (
                "ffffffffffffffff",
                64,
                "ffffffffffffffff",
                "278b27e42e2f0d49",
            ),
            (
                "3000000000000000",
                64,
                "1000000000000001",
                "30649edf9be7d2c2",
            ),
            (
                "88bca90e90875a7f0f79c384627bafb2",
                128,
                "0000000000000000",
                "2269552ab0f85ca6",
            ),
            // Longer-than-t8 key check, value produced by go-pkcs12's internal rc2 (v0.2.0).
            (
                "88bca90e90875a7f0f79c384627bafb2",
                64,
                "0000000000000000",
                "1a807d272bbe5db1",
            ),
        ];
        for (key, bits, pt, ct) in cases {
            let k = hex(key);
            let p: [u8; 8] = hex(pt).try_into().unwrap();
            let got = rc2_encrypt_block(&k, bits, p);
            assert_eq!(got.to_vec(), hex(ct), "key={key} bits={bits}");
        }
    }

    #[test]
    fn bmp_password_encoding() {
        assert_eq!(bmp_password("ab"), vec![0x00, b'a', 0x00, b'b', 0x00, 0x00]);
    }

    #[test]
    fn kdf_is_deterministic() {
        let pwd = bmp_password("changeit");
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let k1 = pkcs12_kdf(1, &salt, &pwd, 2048, 24);
        let k2 = pkcs12_kdf(1, &salt, &pwd, 2048, 24);
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 24);
        assert_ne!(
            pkcs12_kdf(1, &salt, &pwd, 2048, 24),
            pkcs12_kdf(2, &salt, &pwd, 2048, 24)
        );
    }
}
