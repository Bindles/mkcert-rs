//! Differential parity tests against the Go mkcert v1.4.4 oracle.
//!
//! Set ORACLE_BIN to the path of the Go binary (see scripts/fetch-oracle.sh).
//! When ORACLE_BIN is unset these tests are skipped; CI and `scripts/run-parity.sh`
//! set it and also run the wider Python matrix in tests/fixtures/parity_check.py.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mkcert")
}

fn oracle_bin() -> Option<String> {
    std::env::var("ORACLE_BIN").ok().filter(|s| !s.is_empty())
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "mkcert-rs-parity-{}-{}-{}",
            name,
            std::process::id(),
            n
        ));
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn norm(text: &str, caroot: &Path) -> String {
    let caroot_s = caroot.to_string_lossy().to_string();
    let mut out = String::new();
    for line in text.replace("\r\n", "\n").lines() {
        if line.starts_with("It will expire on ") {
            out.push_str("It will expire on <DATE>\n");
        } else {
            out.push_str(&line.replace(&caroot_s, "<CAROOT>"));
            out.push('\n');
        }
    }
    out
}

struct RunResult {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(bin_path: &str, args: &[&str], work: &Path, caroot: &Path) -> RunResult {
    let out = Command::new(bin_path)
        .args(args)
        .current_dir(work)
        .env("CAROOT", caroot)
        .env("TRUST_STORES", "nss")
        .env_remove("JAVA_HOME")
        .output()
        .expect("spawn");
    RunResult {
        code: out.status.code().unwrap_or(-1),
        stdout: norm(&String::from_utf8_lossy(&out.stdout), caroot),
        stderr: norm(&String::from_utf8_lossy(&out.stderr), caroot),
    }
}

/// Run rust and go with the same arguments in separate work dirs and CAROOTs,
/// then assert exit code, stdout and stderr (with dates and CAROOT normalized) match.
/// Returns None when ORACLE_BIN is not set.
fn assert_same(name: &str, args: &[&str]) -> Option<TempDir> {
    let Some(oracle) = oracle_bin() else {
        eprintln!("skipping parity test: ORACLE_BIN is not set");
        return None;
    };
    let dir = TempDir::new(name);
    let mut results = Vec::new();
    for (label, binary) in [("rust", bin().to_string()), ("go", oracle)] {
        let work = dir.path().join(format!("{label}-work"));
        let caroot = dir.path().join(format!("{label}-caroot"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&caroot).unwrap();
        let r = run(&binary, args, &work, &caroot);
        results.push((label, r));
    }
    let (_, rust) = &results[0];
    let (_, go) = &results[1];
    assert_eq!(rust.code, go.code, "{name}: exit code");
    assert_eq!(rust.stdout, go.stdout, "{name}: stdout");
    assert_eq!(
        rust.stderr, go.stderr,
        "{name}: stderr\n--- rust ---\n{}\n--- go ---\n{}",
        rust.stderr, go.stderr
    );
    Some(dir)
}

#[test]
fn oracle_cli_outputs_match() {
    if oracle_bin().is_none() {
        eprintln!("skipping parity test: ORACLE_BIN is not set");
        return;
    }
    let cases: &[(&str, &[&str])] = &[
        ("version", &["-version"]),
        ("help", &["-help"]),
        ("h", &["-h"]),
        ("bogus", &["-bogus"]),
        ("badbool", &["-install=maybe"]),
        (
            "multi",
            &[
                "example.org",
                "localhost",
                "127.0.0.1",
                "*.example.it",
                "user@example.com",
            ],
        ),
        ("ecdsa", &["-ecdsa", "example.org"]),
        ("client", &["-client", "example.org"]),
        ("wildcard", &["*.example"]),
        ("ipv6", &["::1"]),
        ("email", &["user@example.com"]),
        (
            "pkcs12",
            &["-pkcs12", "-client", "example.org", "localhost"],
        ),
        ("invalid", &["bad name"]),
    ];
    for (name, args) in cases {
        let Some(dir) = assert_same(name, args) else {
            return;
        };
        if *name == "multi" {
            let work = dir.path().join("rust-work");
            let cert = fs::read(work.join("example.org+4.pem")).unwrap();
            assert!(cert.starts_with(b"-----BEGIN CERTIFICATE-----"));
            let key = fs::read(work.join("example.org+4-key.pem")).unwrap();
            assert!(key.starts_with(b"-----BEGIN PRIVATE KEY-----"));
            let ca = fs::read(dir.path().join("rust-caroot").join("rootCA.pem")).unwrap();
            assert!(ca.starts_with(b"-----BEGIN CERTIFICATE-----"));
        }
        if *name == "pkcs12" {
            let work = dir.path().join("rust-work");
            let p12 = fs::read(work.join("example.org+1-client.p12")).unwrap();
            assert_eq!(p12.first(), Some(&0x30));
            assert!(p12.len() > 500);
        }
    }
}

#[test]
fn oracle_and_rust_share_ca_both_ways() {
    let Some(oracle) = oracle_bin() else {
        eprintln!("skipping parity test: ORACLE_BIN is not set");
        return;
    };
    let dir = TempDir::new("cross");
    for (creator_name, creator, consumer_name, consumer) in [
        ("rust", bin().to_string(), "go", oracle.clone()),
        ("go", oracle, "rust", bin().to_string()),
    ] {
        let work = dir.path().join(format!("{creator_name}-work"));
        let caroot = dir.path().join(format!("{creator_name}-caroot"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&caroot).unwrap();
        let first = run(&creator, &["first.example.org"], &work, &caroot);
        assert_eq!(first.code, 0, "{creator_name} creates CA: {}", first.stderr);
        assert!(
            first.stderr.contains("Created a new local CA"),
            "{creator_name}"
        );
        let second = run(&consumer, &["second.example.org"], &work, &caroot);
        assert_eq!(
            second.code, 0,
            "{consumer_name} uses {creator_name} CA: {}",
            second.stderr
        );
        assert!(
            !second.stderr.contains("Created a new local CA"),
            "{consumer_name} must reuse the existing CA"
        );
        assert!(work.join("second.example.org.pem").exists());
        assert!(work.join("second.example.org-key.pem").exists());
    }
}
