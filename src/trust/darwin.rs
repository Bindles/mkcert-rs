//! macOS trust store support via the `security` tool.
//! Upstream also rewrites the trust settings plist to set explicit trust results. Here we
//! rely on `security add-trusted-cert`, which marks the certificate as trusted for SSL and
//! basic X.509. See PARITY.md.

use super::{TrustCtx, command_with_sudo, fatal_if_cmd_err, run_command};

pub fn check_platform(ctx: &TrustCtx) -> bool {
    // Ask the System keychain for certificates with our common name prefix and compare
    // the printed PEM blocks with the CA certificate.
    let mut cmd = std::process::Command::new("security");
    cmd.args([
        "find-certificate",
        "-a",
        "-c",
        &ctx.ca_unique_name,
        "-p",
        "/Library/Keychains/System.keychain",
    ]);
    match cmd.output() {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let want = crate::pem::encode("CERTIFICATE", &ctx.ca_cert_der);
            text.contains(want.trim())
        }
        _ => false,
    }
}

pub fn install_platform(ctx: &TrustCtx) -> bool {
    let argv = vec![
        "security".to_string(),
        "add-trusted-cert".into(),
        "-d".into(),
        "-k".into(),
        "/Library/Keychains/System.keychain".into(),
        ctx.root_ca_path(),
    ];
    let mut cmd = command_with_sudo(&argv);
    let (ok, err, out) = run_command(&mut cmd);
    fatal_if_cmd_err(ok, err.as_ref(), "security add-trusted-cert", &out);
    true
}

pub fn uninstall_platform(ctx: &TrustCtx) -> bool {
    let argv = vec![
        "security".to_string(),
        "remove-trusted-cert".into(),
        "-d".into(),
        ctx.root_ca_path(),
    ];
    let mut cmd = command_with_sudo(&argv);
    let (ok, err, out) = run_command(&mut cmd);
    fatal_if_cmd_err(ok, err.as_ref(), "security remove-trusted-cert", &out);
    true
}
