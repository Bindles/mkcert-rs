//! The mkcert command flow, following upstream main.go and cert.go.

use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;

use chrono::Utc;

use crate::cert::{self, CaInfo, SanName};
use crate::cli::{self, Flags};
use crate::csr::{self, CsrError};
use crate::der;
use crate::keys::Key;
use crate::paths;
use crate::pkcs12;
use crate::trust::{self, TrustCtx};

pub fn fatal(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1);
}

fn fatal_if_err<T>(r: Result<T, String>, msg: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => fatal(&format!("ERROR: {}: {}", msg, e)),
    }
}

/// Entry point for the CLI. Returns the process exit code.
pub fn main_with_args(args: &[String]) -> i32 {
    if args.is_empty() {
        print!("{}", cli::SHORT_USAGE);
        return 0;
    }
    let (flags, positional) = match cli::parse(args) {
        cli::ParseResult::Parsed { flags, args } => (flags, args),
        cli::ParseResult::HelpRequested => {
            // Go's flag.CommandLine exits with code 0 for ErrHelp (-h).
            eprint!("{}", cli::flag_usage());
            return 0;
        }
        cli::ParseResult::Error(msg) => {
            eprintln!("{}", msg);
            eprint!("{}", cli::flag_usage());
            return 2;
        }
    };
    if flags.help {
        print!("{}{}", cli::SHORT_USAGE, cli::ADVANCED_USAGE);
        return 0;
    }
    if flags.version {
        println!("v{}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if flags.caroot {
        if flags.install || flags.uninstall {
            fatal("ERROR: you can't set -[un]install and -CAROOT at the same time");
        }
        println!("{}", paths::get_caroot());
        return 0;
    }
    if flags.install && flags.uninstall {
        fatal("ERROR: you can't set -install and -uninstall at the same time");
    }
    if !flags.csr.is_empty() && (flags.pkcs12 || flags.ecdsa || flags.client) {
        fatal("ERROR: can only combine -csr with -install and -cert-file");
    }
    if !flags.csr.is_empty() && !positional.is_empty() {
        fatal("ERROR: can't specify extra arguments when using -csr");
    }
    let mut m = Mkcert::new(&flags);
    m.run(&positional);
    0
}

struct Mkcert {
    install_mode: bool,
    uninstall_mode: bool,
    pkcs12: bool,
    ecdsa: bool,
    client: bool,
    key_file: String,
    cert_file: String,
    p12_file: String,
    csr_path: String,
    caroot: String,
    ca_cert_der: Vec<u8>,
    ca_subject_der: Vec<u8>,
    ca_serial: Vec<u8>,
    ca_ski: Vec<u8>,
    ca_key: Option<Key>,
    ignore_check_failure: bool,
}

impl Mkcert {
    fn new(f: &Flags) -> Self {
        Mkcert {
            install_mode: f.install,
            uninstall_mode: f.uninstall,
            pkcs12: f.pkcs12,
            ecdsa: f.ecdsa,
            client: f.client,
            key_file: f.key_file.clone(),
            cert_file: f.cert_file.clone(),
            p12_file: f.p12_file.clone(),
            csr_path: f.csr.clone(),
            caroot: String::new(),
            ca_cert_der: Vec::new(),
            ca_subject_der: Vec::new(),
            ca_serial: Vec::new(),
            ca_ski: Vec::new(),
            ca_key: None,
            ignore_check_failure: false,
        }
    }

    fn ca_info(&self) -> CaInfo {
        CaInfo {
            cert_der: self.ca_cert_der.clone(),
            subject_der: self.ca_subject_der.clone(),
            serial_bytes: self.ca_serial.clone(),
            ski: self.ca_ski.clone(),
            key: self.ca_key.clone(),
        }
    }

    fn trust_ctx(&self) -> TrustCtx {
        TrustCtx {
            caroot: self.caroot.clone(),
            ca_cert_der: self.ca_cert_der.clone(),
            ca_serial: self.ca_serial.clone(),
            ca_unique_name: format!(
                "mkcert development CA {}",
                der::decimal_from_be_bytes(&self.ca_serial)
            ),
        }
    }

    fn run(&mut self, args: &[String]) {
        self.caroot = paths::get_caroot();
        if self.caroot.is_empty() {
            fatal("ERROR: failed to find the default CA location, set one as the CAROOT env var");
        }
        fatal_if_err(
            fs::create_dir_all(&self.caroot)
                .map_err(|e| format!("mkdir {}: {}", self.caroot, clean_io_err(&e))),
            "failed to create the CAROOT",
        );
        self.load_ca();

        if self.install_mode {
            self.install();
            if args.is_empty() {
                return;
            }
        } else if self.uninstall_mode {
            self.uninstall();
            return;
        } else {
            let mut warning = false;
            if trust::store_enabled("system") && !self.check_platform() {
                warning = true;
                eprintln!("Note: the local CA is not installed in the system trust store.");
            }
            if trust::store_enabled("nss")
                && trust::nss::has_nss()
                && !trust::nss::certutil_install_help().is_empty()
                && !trust::nss::check_nss(&self.trust_ctx())
            {
                warning = true;
                eprintln!(
                    "Note: the local CA is not installed in the {} trust store.",
                    trust::nss::nss_browsers()
                );
            }
            if trust::store_enabled("java")
                && trust::java::has_java()
                && !trust::java::check_java(&self.trust_ctx())
            {
                warning = true;
                eprintln!("Note: the local CA is not installed in the Java trust store.");
            }
            if warning {
                eprintln!(
                    "Run \"mkcert -install\" for certificates to be trusted automatically ⚠️"
                );
            }
        }

        if !self.csr_path.is_empty() {
            self.make_cert_from_csr();
            return;
        }
        if args.is_empty() {
            eprint!("{}", cli::flag_usage());
            return;
        }

        let mut hosts: Vec<String> = Vec::with_capacity(args.len());
        for name in args {
            if cert::classify_non_hostname(name).is_some() {
                hosts.push(name.clone());
                continue;
            }
            let ascii = if name.is_ascii() {
                name.clone()
            } else {
                match idna::domain_to_ascii(name) {
                    Ok(a) if !a.is_empty() => a,
                    _ => fatal(&format!(
                        "ERROR: {} is not a valid hostname, IP, URL or email: idna: invalid domain name",
                        cli::go_quote(name)
                    )),
                }
            };
            if !cert::is_valid_hostname_ascii(&ascii) {
                fatal(&format!(
                    "ERROR: {} is not a valid hostname, IP, URL or email",
                    cli::go_quote(name)
                ));
            }
            hosts.push(ascii);
        }
        self.make_cert(&hosts);
    }

    fn load_ca(&mut self) {
        let root = Path::new(&self.caroot)
            .join("rootCA.pem")
            .to_string_lossy()
            .into_owned();
        let root_key = Path::new(&self.caroot)
            .join("rootCA-key.pem")
            .to_string_lossy()
            .into_owned();
        if !Path::new(&root).exists() {
            self.new_ca();
        }
        let cert_pem = fatal_if_err(
            fs::read(&root).map_err(|e| format!("open {}: {}", root, clean_io_err(&e))),
            "failed to read the CA certificate",
        );
        let Some((label, der)) = crate::pem::decode(&cert_pem) else {
            fatal("ERROR: failed to read the CA certificate: unexpected content");
        };
        if label != "CERTIFICATE" {
            fatal("ERROR: failed to read the CA certificate: unexpected content");
        }
        let (subject_der, serial, spki_bits) =
            fatal_if_err(cert::parse_cert(&der), "failed to parse the CA certificate");
        let ski = cert::cert_ski_extension(&der).unwrap_or_else(|| cert::sha1_of(&spki_bits));
        self.ca_cert_der = der;
        self.ca_subject_der = subject_der;
        self.ca_serial = serial;
        self.ca_ski = ski;

        if !Path::new(&root_key).exists() {
            return; // keyless mode, where only -install works
        }
        let key_pem = fatal_if_err(
            fs::read(&root_key).map_err(|e| format!("open {}: {}", root_key, clean_io_err(&e))),
            "failed to read the CA key",
        );
        let Some((label, key_der)) = crate::pem::decode(&key_pem) else {
            fatal("ERROR: failed to read the CA key: unexpected content");
        };
        if label != "PRIVATE KEY" {
            fatal("ERROR: failed to read the CA key: unexpected content");
        }
        let key = fatal_if_err(Key::from_pkcs8_der(&key_der), "failed to parse the CA key");
        self.ca_key = Some(key);
    }

    fn new_ca(&mut self) {
        let key = fatal_if_err(
            Key::generate(true, self.ecdsa),
            "failed to generate the CA key",
        );
        let now = Utc::now();
        let cert_der = cert::make_ca(&paths::user_and_hostname(), &key, now);
        let key_pem = fatal_if_err(key.pkcs8_pem(), "failed to encode the CA key");
        let root_key = Path::new(&self.caroot)
            .join("rootCA-key.pem")
            .to_string_lossy()
            .into_owned();
        fatal_if_err(
            write_file(&root_key, key_pem.as_bytes(), 0o400),
            "failed to save CA key",
        );
        let root = Path::new(&self.caroot)
            .join("rootCA.pem")
            .to_string_lossy()
            .into_owned();
        let cert_pem = crate::pem::encode("CERTIFICATE", &cert_der);
        fatal_if_err(
            write_file(&root, cert_pem.as_bytes(), 0o644),
            "failed to save CA certificate",
        );
        eprintln!("Created a new local CA 💥");
    }

    fn trust(&self) -> TrustCtx {
        self.trust_ctx()
    }

    fn check_platform(&self) -> bool {
        if self.ignore_check_failure {
            return true;
        }
        trust::check_platform(&self.trust())
    }

    fn install_platform(&self) -> bool {
        trust::install_platform(&self.trust())
    }

    fn uninstall_platform(&self) -> bool {
        trust::uninstall_platform(&self.trust())
    }

    fn install(&mut self) {
        if trust::store_enabled("system") {
            if self.check_platform() {
                eprintln!("The local CA is already installed in the system trust store! 👍");
            } else {
                if self.install_platform() {
                    eprintln!("The local CA is now installed in the system trust store! ⚡️");
                }
                self.ignore_check_failure = true;
            }
        }
        if trust::store_enabled("nss") && trust::nss::has_nss() {
            if trust::nss::check_nss(&self.trust()) {
                eprintln!(
                    "The local CA is already installed in the {} trust store! 👍",
                    trust::nss::nss_browsers()
                );
            } else if trust::nss::has_certutil() {
                if trust::nss::install_nss(&self.trust()) {
                    eprintln!(
                        "The local CA is now installed in the {} trust store (requires browser restart)! 🦊",
                        trust::nss::nss_browsers()
                    );
                }
            } else if trust::nss::certutil_install_help().is_empty() {
                eprintln!(
                    "Note: {} support is not available on your platform. ℹ️",
                    trust::nss::nss_browsers()
                );
            } else {
                eprintln!(
                    "Warning: \"certutil\" is not available, so the CA can't be automatically installed in {}! ⚠️",
                    trust::nss::nss_browsers()
                );
                eprintln!(
                    "Install \"certutil\" with \"{}\" and re-run \"mkcert -install\" 👈",
                    trust::nss::certutil_install_help()
                );
            }
        }
        if trust::store_enabled("java") && trust::java::has_java() {
            if trust::java::check_java(&self.trust()) {
                eprintln!("The local CA is already installed in Java's trust store! 👍");
            } else if trust::java::has_keytool() {
                trust::java::install_java(&self.trust());
                eprintln!("The local CA is now installed in Java's trust store! ☕️");
            } else {
                eprintln!(
                    "Warning: \"keytool\" is not available, so the CA can't be automatically installed in Java's trust store! ⚠️"
                );
            }
        }
        eprintln!();
    }

    fn uninstall(&mut self) {
        if trust::store_enabled("nss") && trust::nss::has_nss() {
            if trust::nss::has_certutil() {
                trust::nss::uninstall_nss(&self.trust());
            } else if !trust::nss::certutil_install_help().is_empty() {
                eprintln!();
                eprintln!(
                    "Warning: \"certutil\" is not available, so the CA can't be automatically uninstalled from {} (if it was ever installed)! ⚠️",
                    trust::nss::nss_browsers()
                );
                eprintln!(
                    "You can install \"certutil\" with \"{}\" and re-run \"mkcert -uninstall\" 👈",
                    trust::nss::certutil_install_help()
                );
                eprintln!();
            }
        }
        if trust::store_enabled("java") && trust::java::has_java() {
            if trust::java::has_keytool() {
                trust::java::uninstall_java(&self.trust());
            } else {
                eprintln!();
                eprintln!(
                    "Warning: \"keytool\" is not available, so the CA can't be automatically uninstalled from Java's trust store (if it was ever installed)! ⚠️"
                );
                eprintln!();
            }
        }
        if trust::store_enabled("system") && self.uninstall_platform() {
            eprintln!("The local CA is now uninstalled from the system trust store(s)! 👋");
            eprintln!();
        } else if trust::store_enabled("nss") && trust::nss::has_certutil() {
            eprintln!(
                "The local CA is now uninstalled from the {} trust store(s)! 👋",
                trust::nss::nss_browsers()
            );
            eprintln!();
        }
    }

    fn file_names(&self, hosts: &[String]) -> (String, String, String) {
        let first = hosts.first().cloned().unwrap_or_default();
        let mut default_name = first.replace(':', "_").replace('*', "_wildcard");
        if hosts.len() > 1 {
            default_name.push_str(&format!("+{}", hosts.len() - 1));
        }
        if self.client {
            default_name.push_str("-client");
        }
        let cert_file = if !self.cert_file.is_empty() {
            self.cert_file.clone()
        } else {
            format!("./{}.pem", default_name)
        };
        let key_file = if !self.key_file.is_empty() {
            self.key_file.clone()
        } else {
            format!("./{}-key.pem", default_name)
        };
        let p12_file = if !self.p12_file.is_empty() {
            self.p12_file.clone()
        } else {
            format!("./{}.p12", default_name)
        };
        (cert_file, key_file, p12_file)
    }

    fn print_hosts(&self, hosts: &[String]) {
        eprintln!("\nCreated a new certificate valid for the following names 📜");
        for h in hosts {
            eprintln!(" - {}", cli::go_quote(h));
            if paths::is_second_level_wildcard(h) {
                eprintln!(
                    "   Warning: many browsers don't support second-level wildcards like {} ⚠️",
                    cli::go_quote(h)
                );
            }
        }
        for h in hosts {
            if let Some(rest) = h.strip_prefix("*.") {
                eprintln!(
                    "\nReminder: X.509 wildcards only go one level deep, so this won't match a.b.{} ℹ️",
                    rest
                );
                break;
            }
        }
    }

    fn make_cert(&mut self, hosts: &[String]) {
        if self.ca_key.is_none() {
            fatal(
                "ERROR: can't create new certificates because the CA key (rootCA-key.pem) is missing",
            );
        }
        let key = fatal_if_err(
            Key::generate(false, self.ecdsa),
            "failed to generate certificate key",
        );
        let names: Vec<SanName> = hosts
            .iter()
            .map(|h| match cert::classify_non_hostname(h) {
                Some(s) => s,
                None => SanName::Dns(h.clone()),
            })
            .collect();
        let now = Utc::now();
        let cn = if self.pkcs12 {
            hosts.first().map(|s| s.as_str())
        } else {
            None
        };
        let ca = self.ca_info();
        let (cert_der, expiration) = cert::make_leaf(
            &ca,
            &names,
            &paths::user_and_hostname(),
            &key,
            self.client,
            cn,
            now,
        );
        let (cert_file, key_file, p12_file) = self.file_names(hosts);

        if !self.pkcs12 {
            let cert_pem = crate::pem::encode("CERTIFICATE", &cert_der);
            let priv_pem = fatal_if_err(key.pkcs8_pem(), "failed to encode certificate key");
            if cert_file == key_file {
                let mut both = cert_pem.into_bytes();
                both.extend_from_slice(priv_pem.as_bytes());
                fatal_if_err(
                    write_file(&key_file, &both, 0o600),
                    "failed to save certificate and key",
                );
            } else {
                fatal_if_err(
                    write_file(&cert_file, cert_pem.as_bytes(), 0o644),
                    "failed to save certificate",
                );
                fatal_if_err(
                    write_file(&key_file, priv_pem.as_bytes(), 0o600),
                    "failed to save certificate key",
                );
            }
        } else {
            let pkcs8 = fatal_if_err(key.pkcs8_der(), "failed to encode certificate key");
            let pfx = pkcs12::encode(&pkcs8, &cert_der, &self.ca_cert_der, "changeit");
            fatal_if_err(write_file(&p12_file, &pfx, 0o644), "failed to save PKCS#12");
        }

        self.print_hosts(hosts);

        if !self.pkcs12 {
            if cert_file == key_file {
                eprint!("\nThe certificate and key are at \"{}\" ✅\n\n", cert_file);
            } else {
                eprint!(
                    "\nThe certificate is at \"{}\" and the key at \"{}\" ✅\n\n",
                    cert_file, key_file
                );
            }
        } else {
            eprint!("\nThe PKCS#12 bundle is at \"{}\" ✅\n", p12_file);
            eprint!(
                "\nThe legacy PKCS#12 encryption password is the often hardcoded default \"changeit\" ℹ️\n\n"
            );
        }
        eprint!(
            "It will expire on {} 🗓\n\n",
            crate::timeutil::format_expiry(&expiration)
        );
    }

    fn make_cert_from_csr(&mut self) {
        if self.ca_key.is_none() {
            fatal(
                "ERROR: can't create new certificates because the CA key (rootCA-key.pem) is missing",
            );
        }
        let bytes = fatal_if_err(
            fs::read(&self.csr_path)
                .map_err(|e| format!("open {}: {}", self.csr_path, clean_io_err(&e))),
            "failed to read the CSR",
        );
        let info = match csr::parse_csr_pem(&bytes) {
            Ok(i) => i,
            Err(CsrError::BadPem(m)) => fatal(&format!("ERROR: failed to read the CSR: {}", m)),
            Err(CsrError::Parse(m)) => fatal(&format!("ERROR: failed to parse the CSR: {}", m)),
            Err(CsrError::BadSignature(m)) => {
                fatal(&format!("ERROR: invalid CSR signature: {}", m))
            }
        };
        let hosts: Vec<String> = if info.has_san_extension() {
            info.hosts_for_print()
        } else {
            vec![info.common_name.clone().unwrap_or_default()]
        };
        let now = Utc::now();
        let ca = self.ca_info();
        let (cert_der, expiration) = cert::make_csr_cert(
            &ca,
            &info.subject_der,
            &info.spki_der,
            &info.extensions,
            &info.extension_oids,
            info.has_email(),
            self.client,
            now,
        );
        let (cert_file, _, _) = self.file_names(&hosts);
        let cert_pem = crate::pem::encode("CERTIFICATE", &cert_der);
        fatal_if_err(
            write_file(&cert_file, cert_pem.as_bytes(), 0o644),
            "failed to save certificate",
        );
        self.print_hosts(&hosts);
        eprint!("\nThe certificate is at \"{}\" ✅\n\n", cert_file);
        eprint!(
            "It will expire on {} 🗓\n\n",
            crate::timeutil::format_expiry(&expiration)
        );
    }
}

/// Go's os errors are "open <path>: <system message>" without Rust's "(os error N)" suffix.
pub fn clean_io_err(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

pub fn write_file(path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .map_err(|e| format!("open {}: {}", path, clean_io_err(&e)))?;
        f.write_all(data)
            .map_err(|e| format!("write {}: {}", path, clean_io_err(&e)))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(path, data).map_err(|e| format!("open {}: {}", path, clean_io_err(&e)))
    }
}
