//! NSS trust store support (Firefox and Chrome/Chromium on Linux/macOS/Windows).

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    TrustCtx, binary_exists, command_with_sudo, fatal_if_cmd_err, path_exists, run_command,
};

pub fn nss_browsers() -> &'static str {
    if cfg!(any(windows, target_os = "macos")) {
        "Firefox"
    } else {
        "Firefox and/or Chrome/Chromium"
    }
}

pub fn certutil_install_help() -> &'static str {
    if cfg!(windows) {
        ""
    } else if cfg!(target_os = "macos") {
        "brew install nss"
    } else if binary_exists("apt") {
        "apt install libnss3-tools"
    } else if binary_exists("yum") {
        "yum install nss-tools"
    } else if binary_exists("zypper") {
        "zypper install mozilla-nss-tools"
    } else {
        ""
    }
}

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn nss_dbs() -> Vec<String> {
    let home = home();
    vec![
        join(&home, ".pki/nssdb"),
        join(&home, "snap/chromium/current/.pki/nssdb"),
        "/etc/pki/nssdb".to_string(),
    ]
}

fn join(base: &str, rel: &str) -> String {
    Path::new(base).join(rel).to_string_lossy().into_owned()
}

fn firefox_paths() -> Vec<String> {
    vec![
        "/usr/bin/firefox".into(),
        "/usr/bin/firefox-nightly".into(),
        "/usr/bin/firefox-developer-edition".into(),
        "/snap/firefox".into(),
        "/Applications/Firefox.app".into(),
        "/Applications/FirefoxDeveloperEdition.app".into(),
        "/Applications/Firefox Developer Edition.app".into(),
        "/Applications/Firefox Nightly.app".into(),
        "C:\\Program Files\\Mozilla Firefox".into(),
    ]
}

fn firefox_profile_patterns() -> Vec<String> {
    let home = home();
    if cfg!(windows) {
        let profile = std::env::var("USERPROFILE").unwrap_or_default();
        vec![join(&profile, "AppData/Roaming/Mozilla/Firefox/Profiles")]
    } else if cfg!(target_os = "macos") {
        vec![join(
            &home,
            "Library/Application Support/Firefox/Profiles/*",
        )]
    } else {
        vec![
            join(&home, ".mozilla/firefox/*"),
            join(&home, "snap/firefox/common/.mozilla/firefox/*"),
        ]
    }
}

pub fn has_nss() -> bool {
    let mut all = nss_dbs();
    all.extend(firefox_paths());
    all.iter().any(path_exists)
}

fn certutil_path() -> Option<String> {
    if cfg!(target_os = "macos") {
        if binary_exists("certutil") {
            return Some("certutil".into());
        }
        if path_exists("/usr/local/opt/nss/bin/certutil") {
            return Some("/usr/local/opt/nss/bin/certutil".into());
        }
        if let Ok(out) = Command::new("brew").args(["--prefix", "nss"]).output() {
            if out.status.success() {
                let prefix = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let p = join(&prefix, "bin/certutil");
                if path_exists(&p) {
                    return Some(p);
                }
            }
        }
        None
    } else if cfg!(target_os = "linux") {
        if binary_exists("certutil") {
            Some("certutil".into())
        } else {
            None
        }
    } else {
        None
    }
}

pub fn has_certutil() -> bool {
    certutil_path().is_some()
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    // Simple glob with '*' matching any sequence of characters.
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn glob(pattern: &str) -> Vec<String> {
    let p = Path::new(pattern);
    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if !fname.contains('*') {
        return if path_exists(p) {
            vec![pattern.to_string()]
        } else {
            Vec::new()
        };
    }
    let dir: PathBuf = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if wildcard_match(fname, &name) {
                out.push(dir.join(&name).to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

/// NSS profile strings ("sql:<dir>" or "dbm:<dir>") that have a certificate database.
pub fn nss_profiles() -> Vec<String> {
    let mut dirs = nss_dbs();
    for pat in firefox_profile_patterns() {
        dirs.extend(glob(&pat));
    }
    let mut profiles = Vec::new();
    for dir in dirs {
        let p = Path::new(&dir);
        if !p.is_dir() {
            continue;
        }
        if path_exists(p.join("cert9.db")) {
            profiles.push(format!("sql:{}", dir));
        } else if path_exists(p.join("cert8.db")) {
            profiles.push(format!("dbm:{}", dir));
        }
    }
    profiles
}

fn certutil_bin() -> String {
    certutil_path().unwrap_or_else(|| "certutil".into())
}

fn run_certutil(
    args: &[String],
    allow_sudo_retry: bool,
) -> (bool, Option<std::io::Error>, Vec<u8>) {
    let mut cmd = Command::new(certutil_bin());
    cmd.args(args);
    let (ok, err, out) = run_command(&mut cmd);
    if !ok
        && allow_sudo_retry
        && !cfg!(windows)
        && super::bytes_contains(&out, b"SEC_ERROR_READ_ONLY")
    {
        let mut argv = vec![certutil_bin()];
        argv.extend(args.iter().cloned());
        let mut c2 = command_with_sudo(&argv);
        return run_command(&mut c2);
    }
    (ok, err, out)
}

pub fn check_nss(ctx: &TrustCtx) -> bool {
    if !has_certutil() {
        return false;
    }
    let profiles = nss_profiles();
    if profiles.is_empty() {
        return false;
    }
    let mut success = true;
    for profile in &profiles {
        let args = vec![
            "-V".to_string(),
            "-d".into(),
            profile.clone(),
            "-u".into(),
            "L".into(),
            "-n".into(),
            ctx.ca_unique_name.clone(),
        ];
        let mut cmd = Command::new(certutil_bin());
        cmd.args(&args);
        let (ok, _, _) = run_command(&mut cmd);
        if !ok {
            success = false;
        }
    }
    success
}

pub fn install_nss(ctx: &TrustCtx) -> bool {
    let profiles = nss_profiles();
    if profiles.is_empty() {
        eprintln!("ERROR: no {} security databases found", nss_browsers());
        return false;
    }
    for profile in &profiles {
        let args = vec![
            "-A".to_string(),
            "-d".into(),
            profile.clone(),
            "-t".into(),
            "C,,".into(),
            "-n".into(),
            ctx.ca_unique_name.clone(),
            "-i".into(),
            ctx.root_ca_path(),
        ];
        let (ok, err, out) = run_certutil(&args, true);
        fatal_if_cmd_err(
            ok,
            err.as_ref(),
            &format!("certutil -A -d {}", profile),
            &out,
        );
    }
    if !check_nss(ctx) {
        eprintln!(
            "Installing in {} failed. Please report the issue with details about your environment at https://github.com/FiloSottile/mkcert/issues/new 👎",
            nss_browsers()
        );
        eprintln!(
            "Note that if you never started {}, you need to do that at least once.",
            nss_browsers()
        );
        return false;
    }
    true
}

pub fn uninstall_nss(ctx: &TrustCtx) {
    for profile in nss_profiles() {
        let check_args = vec![
            "-V".to_string(),
            "-d".into(),
            profile.clone(),
            "-u".into(),
            "L".into(),
            "-n".into(),
            ctx.ca_unique_name.clone(),
        ];
        let mut check = Command::new(certutil_bin());
        check.args(&check_args);
        if !run_command(&mut check).0 {
            continue;
        }
        let args = vec![
            "-D".to_string(),
            "-d".into(),
            profile.clone(),
            "-n".into(),
            ctx.ca_unique_name.clone(),
        ];
        let (ok, err, out) = run_certutil(&args, true);
        fatal_if_cmd_err(
            ok,
            err.as_ref(),
            &format!("certutil -D -d {}", profile),
            &out,
        );
    }
}
