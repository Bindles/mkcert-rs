//! Trust store installation: Windows CryptoAPI, Linux system stores, macOS keychain,
//! NSS (Firefox/Chrome) databases and the Java trust store.
//!
//! Messages and command lines copy upstream mkcert v1.4.4.

pub mod java;
pub mod nss;

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

use std::path::Path;
use std::process::Command;
#[cfg(unix)]
use std::sync::Once;

pub struct TrustCtx {
    pub caroot: String,
    pub ca_cert_der: Vec<u8>,
    /// Serial number as unsigned big-endian bytes without leading zeros.
    pub ca_serial: Vec<u8>,
    /// "mkcert development CA <decimal serial>"
    pub ca_unique_name: String,
}

impl TrustCtx {
    pub fn root_ca_path(&self) -> String {
        Path::new(&self.caroot)
            .join("rootCA.pem")
            .to_string_lossy()
            .into_owned()
    }
}

pub fn fatal(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1);
}

pub fn fatal_if_err<T>(r: Result<T, String>, msg: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => fatal(&format!("ERROR: {}: {}", msg, e)),
    }
}

pub fn fatal_if_cmd_err(ok: bool, err: Option<&std::io::Error>, cmd: &str, out: &[u8]) {
    if !ok {
        let errs = err.map(|e| e.to_string()).unwrap_or_default();
        fatal(&format!(
            "ERROR: failed to execute \"{}\": {}\n\n{}\n",
            cmd,
            errs,
            String::from_utf8_lossy(out)
        ));
    }
}

pub fn store_enabled(name: &str) -> bool {
    match std::env::var("TRUST_STORES") {
        Ok(s) if !s.is_empty() => s.split(',').any(|x| x == name),
        _ => true,
    }
}

pub fn path_exists<P: AsRef<Path>>(p: P) -> bool {
    p.as_ref().exists()
}

pub fn binary_exists(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') {
        return Path::new(name).is_file();
    }
    let paths = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&paths) {
        if dir.join(name).is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
            for ext in pathext.split(';') {
                if ext.is_empty() {
                    continue;
                }
                if dir
                    .join(format!("{}{}", name, ext.to_ascii_lowercase()))
                    .is_file()
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Run a command and collect combined output (stdout then stderr).
pub fn run_command(cmd: &mut Command) -> (bool, Option<std::io::Error>, Vec<u8>) {
    match cmd.output() {
        Ok(out) => {
            let mut combined = out.stdout;
            combined.extend_from_slice(&out.stderr);
            if out.status.success() {
                (true, None, combined)
            } else {
                let err = std::io::Error::other(format!(
                    "exit status {}",
                    out.status.code().unwrap_or(1)
                ));
                (false, Some(err), combined)
            }
        }
        Err(e) => (false, Some(e), Vec::new()),
    }
}

#[cfg(unix)]
static SUDO_WARNING: Once = Once::new();

/// Mirror upstream commandWithSudo: use sudo only when not root and sudo exists.
pub fn command_with_sudo(argv: &[String]) -> Command {
    #[cfg(unix)]
    {
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            if !binary_exists("sudo") {
                SUDO_WARNING.call_once(|| {
                    eprintln!(
                        "Warning: \"sudo\" is not available, and mkcert is not running as root. The (un)install operation might fail. ⚠️"
                    );
                });
            } else {
                let mut c = Command::new("sudo");
                c.arg("--prompt=Sudo password:");
                c.arg("--");
                c.args(argv);
                return c;
            }
        }
    }
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    c
}

pub fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn check_platform(ctx: &TrustCtx) -> bool {
    #[cfg(windows)]
    {
        return windows::check_platform(ctx);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::check_platform(ctx);
    }
    #[cfg(target_os = "macos")]
    {
        return darwin::check_platform(ctx);
    }
    #[allow(unreachable_code)]
    false
}

pub fn install_platform(ctx: &TrustCtx) -> bool {
    #[cfg(windows)]
    {
        return windows::install_platform(ctx);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::install_platform(ctx);
    }
    #[cfg(target_os = "macos")]
    {
        return darwin::install_platform(ctx);
    }
    #[allow(unreachable_code)]
    false
}

pub fn uninstall_platform(ctx: &TrustCtx) -> bool {
    #[cfg(windows)]
    {
        return windows::uninstall_platform(ctx);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::uninstall_platform(ctx);
    }
    #[cfg(target_os = "macos")]
    {
        return darwin::uninstall_platform(ctx);
    }
    #[allow(unreachable_code)]
    false
}
