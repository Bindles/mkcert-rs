//! CAROOT resolution and the "user@hostname (Full Name)" string used in CA names.
//! Mirrors mkcert v1.4.4 getCAROOT() and cert.go's init().

use std::path::Path;

pub fn path_exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// Resolve the CA folder exactly like upstream: CAROOT env, then platform defaults.
pub fn get_caroot() -> String {
    if let Ok(env) = std::env::var("CAROOT") {
        if !env.is_empty() {
            return env;
        }
    }
    #[cfg(windows)]
    {
        let dir = std::env::var("LocalAppData").unwrap_or_default();
        join(&dir, "mkcert")
    }
    #[cfg(not(windows))]
    {
        let xdg = std::env::var("XDG_DATA_HOME").unwrap_or_default();
        let dir = if !xdg.is_empty() {
            xdg
        } else if cfg!(target_os = "macos") {
            let home = std::env::var("HOME").unwrap_or_default();
            if home.is_empty() {
                return String::new();
            }
            join(&home, "Library/Application Support")
        } else {
            let home = std::env::var("HOME").unwrap_or_default();
            if home.is_empty() {
                return String::new();
            }
            join(&home, ".local/share")
        };
        join(&dir, "mkcert")
    }
}

fn join(base: &str, name: &str) -> String {
    Path::new(base).join(name).to_string_lossy().into_owned()
}

/// Go's userAndHostname: `<user>@<hostname>` plus ` (<Full Name>)` when the full name
/// differs from the user name.
pub fn user_and_hostname() -> String {
    let username = platform_username();
    let mut out = String::new();
    if !username.is_empty() {
        out.push_str(&username);
        out.push('@');
    }
    if let Some(h) = hostname() {
        out.push_str(&h);
        let full = whoami::realname().unwrap_or_default();
        if !full.is_empty() && full != username {
            out.push_str(&format!(" ({})", full));
        }
    }
    out
}

fn hostname() -> Option<String> {
    let h = whoami::hostname().unwrap_or_default();
    if h.is_empty() { None } else { Some(h) }
}

#[cfg(windows)]
fn platform_username() -> String {
    // Go's os/user on Windows returns `DOMAIN\username` for local and domain accounts.
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if user.is_empty() {
        whoami::username().unwrap_or_default()
    } else if domain.is_empty() {
        user
    } else {
        format!("{}\\{}", domain, user)
    }
}

#[cfg(not(windows))]
fn platform_username() -> String {
    let u = whoami::username().unwrap_or_default();
    if u.is_empty() {
        std::env::var("USER").unwrap_or_default()
    } else {
        u
    }
}

/// Go's `(?i)^\*\.[0-9a-z_-]+$` check for second-level wildcard warnings.
pub fn is_second_level_wildcard(h: &str) -> bool {
    match h.strip_prefix("*.") {
        Some(rest) => {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_warning_regex() {
        assert!(is_second_level_wildcard("*.example"));
        assert!(is_second_level_wildcard("*.Example-1"));
        assert!(!is_second_level_wildcard("*.example.com"));
        assert!(!is_second_level_wildcard("*.example.it"));
        assert!(!is_second_level_wildcard("example.com"));
    }
}
