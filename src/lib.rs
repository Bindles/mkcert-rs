//! mkcert-rs: a Rust port of mkcert v1.4.4.
//!
//! The crate is split into the same pieces as upstream:
//! - `cli`: Go `flag`-compatible parsing and exact usage texts
//! - `paths`: CAROOT resolution and the user@hostname string
//! - `cert`: CA and leaf certificate building/parsing (X.509 DER)
//! - `keys`: RSA / ECDSA P-256 keys and signing
//! - `csr`: PKCS #10 parsing and signature verification
//! - `pkcs12`: legacy PKCS #12 encoder (RC2-40 + 3DES + SHA-1 MAC)
//! - `trust`: trust store installers (Windows CryptoAPI, Linux, macOS, NSS, Java)
//! - `run`: the command flow

pub mod cert;
pub mod cli;
pub mod csr;
pub mod der;
pub mod keys;
pub mod paths;
pub mod pem;
pub mod pkcs12;
pub mod run;
pub mod timeutil;
pub mod trust;
