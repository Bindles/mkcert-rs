//! Private keys (RSA and ECDSA P-256), SPKI encoding and signing.

use p256::ecdsa::SigningKey as EcSigningKey;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use signature::{SignatureEncoding, Signer};

use crate::der;

#[derive(Clone)]
pub enum Key {
    Rsa(Box<RsaPrivateKey>),
    Ec(Box<EcSigningKey>),
}

impl Key {
    /// Make a key. Root CAs use RSA 3072 (ECDSA P-256 with `ecdsa`); leaves use RSA 2048.
    pub fn generate(root_ca: bool, ecdsa: bool) -> Result<Key, String> {
        if ecdsa {
            Ok(Key::Ec(Box::new(EcSigningKey::random(&mut OsRng))))
        } else {
            let bits = if root_ca { 3072 } else { 2048 };
            let k = RsaPrivateKey::new(&mut OsRng, bits).map_err(|e| e.to_string())?;
            Ok(Key::Rsa(Box::new(k)))
        }
    }

    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Key, String> {
        if let Ok(k) = <RsaPrivateKey as DecodePrivateKey>::from_pkcs8_der(der_bytes) {
            return Ok(Key::Rsa(Box::new(k)));
        }
        if let Ok(k) = <EcSigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_der(der_bytes) {
            return Ok(Key::Ec(Box::new(k)));
        }
        Err("unsupported private key type".into())
    }

    /// PKCS#8 PrivateKeyInfo DER, as Go's x509.MarshalPKCS8PrivateKey returns.
    pub fn pkcs8_der(&self) -> Result<Vec<u8>, String> {
        match self {
            Key::Rsa(k) => {
                let doc = k.to_pkcs8_der().map_err(|e| e.to_string())?;
                Ok(doc.as_bytes().to_vec())
            }
            Key::Ec(k) => {
                let pem = <EcSigningKey as p256::pkcs8::EncodePrivateKey>::to_pkcs8_pem(
                    k,
                    LineEnding::LF,
                )
                .map_err(|e| e.to_string())?;
                let (_, der_bytes) = crate::pem::decode(pem.as_bytes()).ok_or("bad pem")?;
                Ok(der_bytes)
            }
        }
    }

    pub fn pkcs8_pem(&self) -> Result<String, String> {
        let der_bytes = self.pkcs8_der()?;
        Ok(crate::pem::encode("PRIVATE KEY", &der_bytes))
    }

    /// The public key bits: RSAPublicKey DER for RSA, uncompressed point for ECDSA.
    pub fn public_key_bits(&self) -> Vec<u8> {
        match self {
            Key::Rsa(k) => {
                let pubk = k.to_public_key();
                der::seq(&[
                    der::integer_unsigned(&pubk.n().to_bytes_be()),
                    der::integer_unsigned(&pubk.e().to_bytes_be()),
                ])
            }
            Key::Ec(k) => k
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        }
    }

    /// SubjectPublicKeyInfo DER.
    pub fn spki_der(&self) -> Vec<u8> {
        match self {
            Key::Rsa(_) => der::seq(&[
                der::seq(&[der::oid("1.2.840.113549.1.1.1"), der::null()]),
                der::bit_string(0, &self.public_key_bits()),
            ]),
            Key::Ec(_) => der::seq(&[
                der::seq(&[
                    der::oid("1.2.840.10045.2.1"),
                    der::oid("1.2.840.10045.3.1.7"),
                ]),
                der::bit_string(0, &self.public_key_bits()),
            ]),
        }
    }

    /// Signature algorithm identifier for certificates signed with this key.
    pub fn sig_alg_der(&self) -> Vec<u8> {
        match self {
            Key::Rsa(_) => der::seq(&[der::oid("1.2.840.113549.1.1.11"), der::null()]),
            Key::Ec(_) => der::seq(&[der::oid("1.2.840.10045.4.3.2")]),
        }
    }

    /// Sign a message. Returns the signature bytes (PKCS#1 v1.5 for RSA, ASN.1 DER for ECDSA).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Key::Rsa(k) => {
                let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new((**k).clone());
                let sig = sk.sign(msg);
                sig.to_vec()
            }
            Key::Ec(k) => {
                let sig: p256::ecdsa::Signature = k.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
        }
    }
}
