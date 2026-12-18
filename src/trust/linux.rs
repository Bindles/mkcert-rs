//! Linux system trust store support, matching truststore_linux.go.

use std::io::Write;
use std::process::Stdio;

use super::nss::nss_browsers;
use super::{
    TrustCtx, command_with_sudo, fatal_if_cmd_err, fatal_if_err, path_exists, run_command,
};

struct SystemTrust {
    filename_format: &'static str,
    command: Vec<&'static str>,
}

fn system_trust() -> Option<SystemTrust> {
    if path_exists("/etc/pki/ca-trust/source/anchors/") {
        Some(SystemTrust {
            filename_format: "/etc/pki/ca-trust/source/anchors/%s.pem",
            command: vec!["update-ca-trust", "extract"],
        })
    } else if path_exists("/usr/local/share/ca-certificates/") {
        Some(SystemTrust {
            filename_format: "/usr/local/share/ca-certificates/%s.crt",
            command: vec!["update-ca-certificates"],
        })
    } else if path_exists("/etc/ca-certificates/trust-source/anchors/") {
        Some(SystemTrust {
            filename_format: "/etc/ca-certificates/trust-source/anchors/%s.crt",
            command: vec!["trust", "extract-compat"],
        })
    } else if path_exists("/usr/share/pki/trust/anchors") {
        Some(SystemTrust {
            filename_format: "/usr/share/pki/trust/anchors/%s.pem",
            command: vec!["update-ca-certificates"],
        })
    } else {
        None
    }
}

fn system_trust_filename(st: &SystemTrust, ctx: &TrustCtx) -> String {
    st.filename_format
        .replacen("%s", &ctx.ca_unique_name.replace(' ', "_"), 1)
}

/// Upstream verifies against the loaded system roots; we check that the anchor file holds
/// our CA certificate (the anchor is what the update command consumes).
pub fn check_platform(ctx: &TrustCtx) -> bool {
    let Some(st) = system_trust() else {
        return false;
    };
    let filename = system_trust_filename(&st, ctx);
    match std::fs::read(&filename) {
        Ok(data) => {
            data == ctx.ca_cert_der
                || data == crate::pem::encode("CERTIFICATE", &ctx.ca_cert_der).into_bytes()
        }
        Err(_) => false,
    }
}

pub fn install_platform(ctx: &TrustCtx) -> bool {
    let Some(st) = system_trust() else {
        eprintln!(
            "Installing to the system store is not yet supported on this Linux 😣 but {} will still work.",
            nss_browsers()
        );
        eprintln!(
            "You can also manually install the root certificate at {}.",
            crate::cli::go_quote(&ctx.root_ca_path())
        );
        return false;
    };
    let cert = match std::fs::read(ctx.root_ca_path()) {
        Ok(b) => b,
        Err(e) => fatal_if_err(Err(e.to_string()), "failed to read root certificate"),
    };
    let filename = system_trust_filename(&st, ctx);
    let argv = vec!["tee".to_string(), filename];
    let mut cmd = command_with_sudo(&argv);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match cmd.spawn() {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&cert);
            }
            match child.wait_with_output() {
                Ok(o) => {
                    let mut out = o.stdout;
                    out.extend_from_slice(&o.stderr);
                    let ok = o.status.success();
                    let err = if ok {
                        None
                    } else {
                        Some(std::io::Error::other(format!(
                            "exit status {}",
                            o.status.code().unwrap_or(1)
                        )))
                    };
                    fatal_if_cmd_err(ok, err.as_ref(), "tee", &out);
                }
                Err(e) => fatal_if_cmd_err(false, Some(&e), "tee", &[]),
            }
        }
        Err(e) => fatal_if_cmd_err(false, Some(&e), "tee", &[]),
    }
    let argv: Vec<String> = st.command.iter().map(|s| s.to_string()).collect();
    let mut c2 = command_with_sudo(&argv);
    let (ok, err, out) = run_command(&mut c2);
    fatal_if_cmd_err(ok, err.as_ref(), &st.command.join(" "), &out);
    true
}

pub fn uninstall_platform(ctx: &TrustCtx) -> bool {
    let Some(st) = system_trust() else {
        return false;
    };
    let filename = system_trust_filename(&st, ctx);
    let argv = vec!["rm".to_string(), "-f".to_string(), filename];
    let mut cmd = command_with_sudo(&argv);
    let (ok, err, out) = run_command(&mut cmd);
    fatal_if_cmd_err(ok, err.as_ref(), "rm", &out);

    let legacy = st.filename_format.replacen("%s", "mkcert-rootCA", 1);
    if path_exists(&legacy) {
        let argv = vec!["rm".to_string(), "-f".to_string(), legacy];
        let mut cmd = command_with_sudo(&argv);
        let (ok, err, out) = run_command(&mut cmd);
        fatal_if_cmd_err(ok, err.as_ref(), "rm (legacy filename)", &out);
    }

    let argv: Vec<String> = st.command.iter().map(|s| s.to_string()).collect();
    let mut c2 = command_with_sudo(&argv);
    let (ok, err, out) = run_command(&mut c2);
    fatal_if_cmd_err(ok, err.as_ref(), &st.command.join(" "), &out);
    true
}
