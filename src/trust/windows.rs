//! Windows trust store (CurrentUser Root) through the CryptoAPI, like upstream.

use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_STORE_ADD_REPLACE_EXISTING, CertAddEncodedCertificateToStore,
    CertCloseStore, CertDeleteCertificateFromStore, CertDuplicateCertificateContext,
    CertEnumCertificatesInStore, CertOpenSystemStoreW, HCERTSTORE, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};

use super::{TrustCtx, fatal, fatal_if_err};
use crate::pem;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_root_store() -> Result<HCERTSTORE, String> {
    let name = wide("ROOT");
    let store = unsafe { CertOpenSystemStoreW(0, name.as_ptr()) };
    if store.is_null() {
        Err(format!(
            "failed to open windows root store: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(store)
    }
}

unsafe fn cert_bytes<'a>(ctx: *const CERT_CONTEXT) -> &'a [u8] {
    let c = unsafe { &*ctx };
    if c.pbCertEncoded.is_null() || c.cbCertEncoded == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize) }
    }
}

/// Serial number from CERT_INFO as unsigned big-endian bytes without leading zeros.
unsafe fn cert_serial(ctx: *const CERT_CONTEXT) -> Vec<u8> {
    let c = unsafe { &*ctx };
    if c.pCertInfo.is_null() {
        return Vec::new();
    }
    let info = unsafe { &*c.pCertInfo };
    let blob = &info.SerialNumber;
    if blob.pbData.is_null() || blob.cbData == 0 {
        return Vec::new();
    }
    let le = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) };
    let mut be: Vec<u8> = le.iter().rev().copied().collect();
    while be.len() > 1 && be[0] == 0 {
        be.remove(0);
    }
    be
}

fn store_has_serial(store: HCERTSTORE, serial: &[u8]) -> bool {
    let mut prev: *const CERT_CONTEXT = ptr::null();
    loop {
        let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
        if ctx.is_null() {
            return false;
        }
        if unsafe { cert_serial(ctx) } == serial {
            return true;
        }
        prev = ctx;
    }
}

pub fn check_platform(ctx: &TrustCtx) -> bool {
    match open_root_store() {
        Ok(store) => {
            let found = store_has_serial(store, &ctx.ca_serial);
            unsafe {
                CertCloseStore(store, 0);
            }
            found
        }
        Err(_) => false,
    }
}

pub fn install_platform(ctx: &TrustCtx) -> bool {
    let pem_bytes = match std::fs::read(ctx.root_ca_path()) {
        Ok(b) => b,
        Err(e) => fatal_if_err(Err(e.to_string()), "failed to read root certificate"),
    };
    let der = match pem::decode(&pem_bytes) {
        Some((label, der)) if label == "CERTIFICATE" => der,
        _ => fatal_if_err(Err("invalid PEM data".into()), "decode pem"),
    };
    let store = fatal_if_err(open_root_store(), "open root store");
    let ok = unsafe {
        CertAddEncodedCertificateToStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
            CERT_STORE_ADD_REPLACE_EXISTING,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            CertCloseStore(store, 0);
        }
        fatal(&format!("ERROR: add cert: failed adding cert: {}", e));
    }
    unsafe {
        CertCloseStore(store, 0);
    }
    true
}

pub fn uninstall_platform(ctx: &TrustCtx) -> bool {
    let store = fatal_if_err(open_root_store(), "open root store");
    let mut prev: *const CERT_CONTEXT = ptr::null();
    let mut deleted_any = false;
    loop {
        let ctx_ptr = unsafe { CertEnumCertificatesInStore(store, prev) };
        if ctx_ptr.is_null() {
            break;
        }
        let serial = unsafe { cert_serial(ctx_ptr) };
        if !serial.is_empty() && serial == ctx.ca_serial {
            let dup = unsafe { CertDuplicateCertificateContext(ctx_ptr) };
            if dup.is_null() {
                let e = std::io::Error::last_os_error();
                unsafe {
                    CertCloseStore(store, 0);
                }
                fatal(&format!(
                    "ERROR: delete cert: failed duplicating context: {}",
                    e
                ));
            }
            let ret = unsafe { CertDeleteCertificateFromStore(dup) };
            if ret == 0 {
                let e = std::io::Error::last_os_error();
                unsafe {
                    CertCloseStore(store, 0);
                }
                fatal(&format!(
                    "ERROR: delete cert: failed deleting certificate: {}",
                    e
                ));
            }
            deleted_any = true;
        }
        prev = ctx_ptr;
    }
    unsafe {
        CertCloseStore(store, 0);
    }
    if !deleted_any {
        fatal("ERROR: delete cert: no certs found");
    }
    true
}

#[allow(dead_code)]
fn _unused(ctx: *const CERT_CONTEXT) -> usize {
    unsafe { cert_bytes(ctx).len() }
}
