//! Go `flag`-compatible parser for mkcert's flags, with the exact usage texts.

pub const SHORT_USAGE: &str = "Usage of mkcert:

\t$ mkcert -install
\tInstall the local CA in the system trust store.

\t$ mkcert example.org
\tGenerate \"example.org.pem\" and \"example.org-key.pem\".

\t$ mkcert example.com myapp.dev localhost 127.0.0.1 ::1
\tGenerate \"example.com+4.pem\" and \"example.com+4-key.pem\".

\t$ mkcert \"*.example.it\"
\tGenerate \"_wildcard.example.it.pem\" and \"_wildcard.example.it-key.pem\".

\t$ mkcert -uninstall
\tUninstall the local CA (but do not delete it).

";

pub const ADVANCED_USAGE: &str = "Advanced options:

\t-cert-file FILE, -key-file FILE, -p12-file FILE
\t    Customize the output paths.

\t-client
\t    Generate a certificate for client authentication.

\t-ecdsa
\t    Generate a certificate with an ECDSA key.

\t-pkcs12
\t    Generate a \".p12\" PKCS #12 file, also know as a \".pfx\" file,
\t    containing certificate and key for legacy applications.

\t-csr CSR
\t    Generate a certificate based on the supplied CSR. Conflicts with
\t    all other flags and arguments except -install and -cert-file.

\t-CAROOT
\t    Print the CA certificate and key storage location.

\t$CAROOT (environment variable)
\t    Set the CA certificate and key storage location. (This allows
\t    maintaining multiple local CAs in parallel.)

\t$TRUST_STORES (environment variable)
\t    A comma-separated list of trust stores to install the local
\t    root CA into. Options are: \"system\", \"java\" and \"nss\" (includes
\t    Firefox). Autodetected by default.

";

pub const USAGE_FOOTER: &str = "For more options, run \"mkcert -help\".\n";

/// Usage printed by flag.Usage (to stderr).
pub fn flag_usage() -> String {
    format!("{}{}", SHORT_USAGE, USAGE_FOOTER)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Flags {
    pub install: bool,
    pub uninstall: bool,
    pub pkcs12: bool,
    pub ecdsa: bool,
    pub client: bool,
    pub help: bool,
    pub caroot: bool,
    pub csr: String,
    pub cert_file: String,
    pub key_file: String,
    pub p12_file: String,
    pub version: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseResult {
    Parsed {
        flags: Flags,
        args: Vec<String>,
    },
    /// -h was given (help flag is "-help"). Usage goes to stderr, exit code 2.
    HelpRequested,
    /// Flag error message (printed before usage), exit code 2.
    Error(String),
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Go strconv.Quote for the strings we print (host names). Escapes quotes, backslashes and
/// control characters; printable non-ASCII stays as is.
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse the command line the way Go's flag.CommandLine does for mkcert's flags.
/// `args` must not include argv[0].
pub fn parse(args: &[String]) -> ParseResult {
    let mut flags = Flags::default();
    let mut rest: Vec<String> = args.to_vec();
    let mut i = 0usize;
    while i < rest.len() {
        let s = rest[i].clone();
        if s.len() < 2 || !s.starts_with('-') {
            break;
        }
        let mut num_minuses = 1usize;
        if s.as_bytes()[1] == b'-' {
            num_minuses = 2;
            if s.len() == 2 {
                // "--" terminates the flags.
                i += 1;
                break;
            }
        }
        let name = &s[num_minuses..];
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return ParseResult::Error(format!("bad flag syntax: {}", s));
        }
        i += 1;
        let mut has_value = false;
        let mut value = String::new();
        let mut flag_name = name.to_string();
        if let Some(eq) = name.find('=') {
            value = name[eq + 1..].to_string();
            flag_name = name[..eq].to_string();
            has_value = true;
        }
        let is_bool = matches!(
            flag_name.as_str(),
            "install" | "uninstall" | "pkcs12" | "ecdsa" | "client" | "help" | "CAROOT" | "version"
        );
        let is_string = matches!(
            flag_name.as_str(),
            "csr" | "cert-file" | "key-file" | "p12-file"
        );
        if !is_bool && !is_string {
            if flag_name == "h" {
                return ParseResult::HelpRequested;
            }
            return ParseResult::Error(format!("flag provided but not defined: -{}", flag_name));
        }
        if is_bool {
            let b = if has_value {
                match parse_bool(&value) {
                    Some(b) => b,
                    None => {
                        return ParseResult::Error(format!(
                            "invalid boolean value {} for -{}: parse error",
                            go_quote(&value),
                            flag_name
                        ));
                    }
                }
            } else {
                true
            };
            match flag_name.as_str() {
                "install" => flags.install = b,
                "uninstall" => flags.uninstall = b,
                "pkcs12" => flags.pkcs12 = b,
                "ecdsa" => flags.ecdsa = b,
                "client" => flags.client = b,
                "help" => flags.help = b,
                "CAROOT" => flags.caroot = b,
                "version" => flags.version = b,
                _ => {}
            }
        } else {
            let v = if has_value {
                value
            } else if i < rest.len() {
                let v = rest[i].clone();
                i += 1;
                v
            } else {
                return ParseResult::Error(format!("flag needs an argument: -{}", flag_name));
            };
            match flag_name.as_str() {
                "csr" => flags.csr = v,
                "cert-file" => flags.cert_file = v,
                "key-file" => flags.key_file = v,
                "p12-file" => flags.p12_file = v,
                _ => {}
            }
        }
    }
    rest.drain(0..i);
    ParseResult::Parsed { flags, args: rest }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> ParseResult {
        parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn single_and_double_dash() {
        let ParseResult::Parsed { flags, args } = p(&["-install", "--ecdsa", "example.org"]) else {
            panic!()
        };
        assert!(flags.install && flags.ecdsa);
        assert_eq!(args, vec!["example.org"]);
    }

    #[test]
    fn string_flags_take_next_arg() {
        let ParseResult::Parsed { flags, args } = p(&["-csr", "a.csr", "--cert-file=c.pem", "x"])
        else {
            panic!()
        };
        assert_eq!(flags.csr, "a.csr");
        assert_eq!(flags.cert_file, "c.pem");
        assert_eq!(args, vec!["x"]);
    }

    #[test]
    fn bool_flags_do_not_take_next_arg() {
        let ParseResult::Parsed { flags, args } = p(&["-install", "false"]) else {
            panic!()
        };
        assert!(flags.install);
        assert_eq!(args, vec!["false"]);
    }

    #[test]
    fn errors_match_go() {
        assert_eq!(
            p(&["-bogus"]),
            ParseResult::Error("flag provided but not defined: -bogus".into())
        );
        assert_eq!(
            p(&["-csr"]),
            ParseResult::Error("flag needs an argument: -csr".into())
        );
        assert_eq!(
            p(&["-install=maybe"]),
            ParseResult::Error("invalid boolean value \"maybe\" for -install: parse error".into())
        );
        assert_eq!(p(&["-h"]), ParseResult::HelpRequested);
        assert_eq!(
            p(&["---x"]),
            ParseResult::Error("bad flag syntax: ---x".into())
        );
    }

    #[test]
    fn double_dash_ends_flags() {
        let ParseResult::Parsed { flags, args } = p(&["--", "-install", "a"]) else {
            panic!()
        };
        assert!(!flags.install);
        assert_eq!(args, vec!["-install", "a"]);
    }
}
