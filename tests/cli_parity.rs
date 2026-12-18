//! Golden CLI parity tests. The expected files in tests/fixtures/golden/ were captured
//! from the Go mkcert v1.4.4 binary (see tests/fixtures/README.md).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mkcert")
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("golden")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "mkcert-rs-cli-{}-{}-{}",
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

fn read_golden(name: &str, ext: &str) -> String {
    fs::read_to_string(golden_dir().join(format!("{name}.{ext}")))
        .unwrap()
        .replace("\r\n", "\n")
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Replace the "It will expire on ..." date with a placeholder.
fn strip_install_notes(s: &str) -> String {
    s.lines()
        .filter(|line| {
            !line.starts_with("Note: the local CA is not installed in the ")
                && !line.starts_with(
                    "Run \"mkcert -install\" for certificates to be trusted automatically",
                )
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if s.ends_with('\n') { "\n" } else { "" }
}

fn normalize_dates(s: &str) -> String {
    s.lines()
        .map(|line| {
            if line.starts_with("It will expire on ") {
                "It will expire on <DATE> 🗓".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if s.ends_with('\n') { "\n" } else { "" }
}

fn run(args: &[&str], work: &Path, caroot: &Path) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(work)
        .env("CAROOT", caroot)
        .env("TRUST_STORES", "nss")
        .env_remove("JAVA_HOME")
        .output()
        .expect("run mkcert")
}

fn check_golden(name: &str, args: &[&str], normalize_date: bool) {
    let dir = TempDir::new(name);
    let work = dir.path().join("work");
    let caroot = dir.path().join("caroot");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&caroot).unwrap();
    let out = run(args, &work, &caroot);
    let want_code: i32 = read_golden(name, "code").trim().parse().unwrap();
    let got_code = out.status.code().unwrap_or(-1);
    assert_eq!(got_code, want_code, "{name}: exit code");
    let got_stdout = normalize_newlines(&String::from_utf8_lossy(&out.stdout));
    let got_stderr = normalize_newlines(&String::from_utf8_lossy(&out.stderr));
    let want_stdout = read_golden(name, "stdout");
    let want_stderr = read_golden(name, "stderr");
    assert_eq!(got_stdout, want_stdout, "{name}: stdout");
    if normalize_date {
        assert_eq!(
            strip_install_notes(&normalize_dates(&got_stderr)),
            strip_install_notes(&want_stderr),
            "{name}: stderr"
        );
    } else {
        assert_eq!(got_stderr, want_stderr, "{name}: stderr");
    }
}

#[test]
fn no_args_prints_short_usage() {
    check_golden("no_args", &[], false);
}

#[test]
fn version_flag() {
    check_golden("version", &["-version"], false);
}

#[test]
fn help_flag_prints_short_and_advanced_usage() {
    check_golden("help", &["-help"], false);
}

#[test]
fn h_flag_prints_usage_and_exits_zero() {
    check_golden("h_flag", &["-h"], false);
}

#[test]
fn unknown_flag_matches_go_flag_error() {
    check_golden("unknown_flag", &["-bogus"], false);
}

#[test]
fn missing_flag_value_matches_go_flag_error() {
    check_golden("missing_value", &["-csr"], false);
}

#[test]
fn invalid_boolean_matches_go_flag_error() {
    check_golden("bad_bool", &["-install=maybe"], false);
}

#[test]
fn bad_flag_syntax_matches_go_flag_error() {
    check_golden("bad_syntax", &["---x"], false);
}

#[test]
fn caroot_conflict_message() {
    check_golden("caroot_conflict", &["-CAROOT", "-install"], false);
}

#[test]
fn install_uninstall_conflict_message() {
    check_golden(
        "install_uninstall_conflict",
        &["-install", "-uninstall"],
        false,
    );
}

#[test]
fn csr_conflict_message() {
    check_golden("csr_conflict", &["-csr", "x.csr", "-ecdsa"], false);
}

#[test]
fn csr_extra_args_message() {
    check_golden("csr_extra_args", &["-csr", "x.csr", "example.org"], false);
}

#[test]
fn multi_name_generation_matches_golden_output() {
    check_golden(
        "gen_multi",
        &[
            "example.org",
            "localhost",
            "127.0.0.1",
            "*.example.it",
            "user@example.com",
        ],
        true,
    );
    // The golden test only checks output; check the produced files too in a fresh run.
    let dir = TempDir::new("gen_files");
    let work = dir.path().join("work");
    let caroot = dir.path().join("caroot");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&caroot).unwrap();
    let out = run(
        &[
            "example.org",
            "localhost",
            "127.0.0.1",
            "*.example.it",
            "user@example.com",
        ],
        &work,
        &caroot,
    );
    assert!(out.status.success());
    assert!(caroot.join("rootCA.pem").exists());
    assert!(caroot.join("rootCA-key.pem").exists());
    assert!(work.join("example.org+4.pem").exists());
    assert!(work.join("example.org+4-key.pem").exists());
    let cert = fs::read_to_string(work.join("example.org+4.pem")).unwrap();
    assert!(cert.starts_with("-----BEGIN CERTIFICATE-----\n"));
}

#[test]
fn caroot_flag_prints_the_env_override() {
    let dir = TempDir::new("caroot_flag");
    let work = dir.path().join("work");
    let caroot = dir.path().join("my-caroot");
    fs::create_dir_all(&work).unwrap();
    let out = run(&["-CAROOT"], &work, &caroot);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        caroot.to_string_lossy()
    );
    assert!(!caroot.exists(), "-CAROOT must not create the folder");
}

#[test]
fn invalid_names_fail_with_exit_code_one() {
    let dir = TempDir::new("invalid_names");
    let work = dir.path().join("work");
    let caroot = dir.path().join("caroot");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&caroot).unwrap();
    let out = run(&["bad name"], &work, &caroot);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ERROR: \"bad name\" is not a valid hostname, IP, URL or email"));
    // Fill in the blank: check the file-exists behavior for custom output paths.
    let out2 = run(
        &["-cert-file", "c.pem", "-key-file", "k.pem", "example.org"],
        &work,
        &caroot,
    );
    assert!(out2.status.success());
    assert!(work.join("c.pem").exists() && work.join("k.pem").exists());
}
