# 19 · mkcert — port spec

> Copied from the catalog spec `docs/specs/19-mkcert.md` in
> `C:\project\Port\Go` (see `../CATALOG.md`, rank #19, Wave 1).
> The implementation record is in `../PARITY.md`.

# 19 · mkcert

| Field | Value |
|---|---|
| Rank | #19 of 50 · 60,066 stars · 17 Dec 2026 |
| Upstream | https://github.com/FiloSottile/mkcert |
| License | BSD-3-Clause (permissive) |
| Upstream release | v1.4.4 |
| Go module | `filippo.io/mkcert` · go 1.18 |
| Category | Developer CLI (local TLS certificates) |
| Port folder | `C:\project\Port\Go\mkcert-rs` · own git repo |
| Cargo package / binaries | `mkcert-rs` / `mkcert` |
| Wave | 1 |
| Effort | S |

## What it is

mkcert makes locally-trusted development certificates with no configuration.
It creates a local CA, installs that CA into the system and browser trust
stores, and issues leaf certificates for the host names or IP addresses you
pass. It also supports client certificates (`-client`), S/MIME certificates
(email addresses in the name list), PKCS#12 output (`-pkcs12`) and CSR-based
issuance (`-csr`).

## Upstream surface to match

### CLI (`mkcert`)

- `mkcert -install` (create the CA if missing, install into trust stores),
  `mkcert -uninstall` (remove the CA from all trust stores), `mkcert -CAROOT`
  (print the CA folder path), `mkcert -help` (usage text).
- Certificate options (must come before the names):
  - `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE` (custom output paths),
  - `-client` (client auth EKU instead of server auth),
  - `-ecdsa` (ECDSA leaf key instead of RSA),
  - `-pkcs12` (also write a `.p12` file containing cert and key),
  - `-csr CSR` (issue from an existing CSR; conflicts with other flags and
    name arguments except `-install` and `-cert-file`).
- Name arguments: hostnames, wildcards (`*.example.com`), IP addresses
  (IPv4 and IPv6), email addresses (S/MIME). Invalid names produce Go-flag-
  style usage errors with the same exit code (2).
- Go `flag` parsing behavior: single-dash long flags, `-flag value`,
  `-flag=value`, `--flag` accepted, `-h`/`-help`, unknown flag message and
  usage text printed to stderr; `--` handling. The Rust parser must match.
  (mkcert has no positional subcommands; flags and names are the whole CLI.)
- Environment variables: `CAROOT` (CA folder override), `TRUST_STORES`
  (comma-separated list from `system`, `java`, `nss`; empty = all), `JAVA_HOME`
  (for the Java trust store), `NODE_EXTRA_CA_CERTS` (not used by mkcert;
  only docs example).

### CA files and default paths

- Files in `CAROOT`: `rootCA.pem` (certificate), `rootCA-key.pem` (private
  key, mode 0600), `rootCA.crt`? (verify; on Windows `rootCA.pem` is used).
- Default CA folder: platform user config/data dir + `mkcert` (Linux:
  `$XDG_DATA_HOME/mkcert` or `~/.local/share/mkcert`; macOS:
  `~/Library/Application Support/mkcert`; Windows: `%LocalAppData%\mkcert`).
  `mkcert -CAROOT` prints the resolved path; `CAROOT` overrides.
- Leaf output: default `./<first-name>+<n>.pem` (key) and `...-key.pem`?
  Verify the exact default file naming rule from v1.4.4 in parity tests
  (names with wildcards/IP/email get sanitized; existing files get numeric
  suffix `+2`, `+3`).
- Certificate properties: CA subject `mkcert development CA <timestamp> <hostname>`
  (org `mkcert development CA`), validity 10 years; leaf subject
  `mkcert development certificate` (org `mkcert development certificate`),
  validity ~2 years 3 months; KeyUsage (digitalSignature, keyEncipherment
  for RSA; extKeyUsage serverAuth or clientAuth; emailProtection for email
  names), BasicConstraints CA:FALSE, SAN entries in input order (DNS, IP,
  email), random serial, SKI/AKI, SHA-256 signature.
- RSA 2048 default leaf and CA (verify CA key type in v1.4.4), `-ecdsa`
  leaf: ECDSA P-256 (or P-384? verify in source); `-pkcs12`: password
  `"mkcert"`? (verify; legacy PKCS#12 friendly name).
- S/MIME: when an email address is in the name list, add emailProtection
  EKU and SAN rfc822Name (coexists with serverAuth? verify).

### Trust store installation

- Supported stores per README:
  - Windows: system store via `certutil` (CurrentUser Root),
  - macOS: system keychain (`security add-trusted-cert`), Firefox (NSS
    `certutil`), Chrome/Chromium keychain? (README lists Chrome/Chromium on
    some platforms),
  - Linux: `update-ca-trust` (Fedora/RHEL), `update-ca-certificates`
    (Debian/Ubuntu/openSUSE/SLES), `trust` (Arch), NSS (Firefox, Chrome on
    Linux), Java trust store when `JAVA_HOME` is set,
  - Firefox (macOS and Linux only), Java (`JAVA_HOME`), `TRUST_STORES` subset
    selection (`system`, `java`, `nss`).
- `-install` and `-uninstall` behavior: idempotent install, trust check
  messages to stdout (`The local CA is now installed in the ... trust store(s)!`),
  warnings when a store is missing (for example `certutil` not in PATH),
  firefox profiles discovery (`profiles.ini`, snap/flatpak paths?), `-uninstall`
  removes the CA from stores it was added to.

## Parity requirements

1. CLI parsing and help/error text: match Go `flag` output and exit codes for
   valid and invalid invocations (`-help`, unknown flag, bad combo `-csr`
   with names, `-pkcs12` without value?, names starting with `-` after
   options).
2. CA management: default CAROOT resolution matches; existing CA is reused;
   `-install` creates CA only when missing; file names, permissions (0600
   key) and PEM encodings match; error messages for unreadable CA files.
3. Certificate parity (property-based): for the same inputs, the Rust cert
   has the same subject/issuer DN fields, validity lengths, key usages, EKU,
   SAN types and order, signature algorithm, public key type/size, PKCS#12
   structure and password. Byte equality is impossible (random keys/serials);
   a test verifies that a Go-mkcert CA can sign? (no, CAs differ) — instead
   compare parsed fields and check Rust certs validate against the Rust CA
   with Go's `crypto/x509` and `openssl verify`.
4. Cross-trust: a cert generated by Go mkcert in a `CAROOT` is accepted as
   valid by Rust CA parsing tools, and a Rust-generated CA + leaf is accepted
   by Go's `crypto/x509` verification and by the OS trust store after
   `-install`.
5. Trust stores: on Windows CI, after `mkcert -install` (Rust) the CA appears
   in the CurrentUser Root store and `certutil -verify`/PowerShell
   `Test-Certificate`-style checks succeed; `-uninstall` removes it. On Linux
   CI (Debian and Fedora images), the system store update command runs and
   the CA is present in the bundle; NSS/Java tested when tools are installed.
   Exact stdout text matches upstream for success and skip paths.
6. `-csr`, `-client`, `-pkcs12`, `-ecdsa`, email (S/MIME) flows all work and
   match properties.
7. Default output file naming and overwrite/suffix behavior match.

## Deliberate limits

- Private keys and serials are random; parity is properties, not bytes.
- Browser trust for Firefox/Chrome depends on NSS tools (`certutil`/`cert9.db`)
  and browser-specific profiles. Tests cover NSS databases in temp profiles;
  live browser launches are out of scope.
- Mobile devices and manual installs on other systems are documentation, not
  code. The port keeps the README guidance and `mkcert -CAROOT` output.
- macOS keychain and Firefox on macOS are implemented and covered by
  property tests/manual checklist, but CI gates run on Windows and Linux.

## Rust design

- Single crate `mkcert-rs` with modules (or small workspace):
  - `cli` (hand-written flag parser matching Go `flag` exactly, usage text),
  - `paths` (CAROOT resolution per OS via `dirs`/`directories`),
  - `ca` (load/create CA; PEM read/write with `rustls-pemfile`/`rcgen`;
    key permissions with `std::fs` + platform APIs),
  - `cert` (leaf generation: `rcgen` for CSR/CA signing with RSA and ECDSA
    keys; SAN handling; custom extensions; S/MIME; `-csr` parsing with
    `x509-parser`; PKCS#12 via `p12`/`openssl`-free crate or `rust-openssl`
    if needed—prefer pure Rust `pkcs12` writer),
  - `trust` (per-OS store installers: Windows `certutil`/CryptoAPI through
    `windows` crate or command; macOS `security` + `certutil`; Linux
    `update-ca-certificates`/`update-ca-trust`/`trust` + NSS; Java `keytool`
    or direct `cacerts` JKS edit; Firefox profile discovery),
  - `output` (default file naming and numbering, `-cert-file`/`-key-file`/
    `-p12-file` handling, overwrite checks).
- Dependencies: `rcgen`, `rustls-pki-types`, `rsa` (with `sha2`), `p256`,
  `x509-parser`, `sha2`, `rand`, `clap` not used (custom parser), `dirs`,
  `pem`, `pkcs12`/`pkcs5` crates, `libc`/`windows-sys` for permissions.
  No Go runtime or OpenSSL CLI dependency for core cert generation.

## Parity verification

- Test matrix with Go mkcert v1.4.4 binary in CI: run both with the same
  arguments in separate `CAROOT`s and temp HOME; compare stdout text
  (normalized for paths), exit codes, default file names and parsed cert
  fields (`openssl x509 -text` parsed into a normalized structure).
- Property test: every generated cert parses with `x509-parser` and Go's
  `crypto/x509`, verifies against the CA, and has expected usage/SANs.
- Trust-store tests on Windows runner (cert store before/after) and Linux
  runners (Debian + Fedora containers) for `-install`/`-uninstall`,
  `TRUST_STORES=system` and NSS temp DB.
- Error-path tests: unwritable CAROOT, corrupt `rootCA.pem`, missing
  `certutil`, invalid name (port in name, spaces), `-csr` conflicts.
- Round-trip: `JAVA_HOME` set with a temp `cacerts` copy; `keytool -list`
  shows the CA after install.
- No upstream unit-test corpus exists; the differential CLI matrix is the
  main harness.

## Milestones

| Milestone | Content | Gate |
|---|---|---|
| M1 | CLI parser + usage/error parity, CAROOT, CA create/load, leaf generation (RSA/ECDSA, SANs) | Differential cert-property matrix |
| M2 | `-client`, `-pkcs12`, `-csr`, S/MIME email names, default file naming | Feature matrix green |
| M3 | Trust stores: Windows + Linux system + NSS + Java; `-uninstall`, `TRUST_STORES` | OS trust store tests |
| M4 | macOS trust + Firefox profile discovery, stdout/message polish, CLI matrix | Full differential matrix |

## Risks

- Trust store command output and behavior differ per OS and tool versions;
  tests should assert store state (cert present/absent) plus stable messages.
- PKCS#12 output compatibility (legacy ciphers) needs care; `-pkcs12` files
  must open with `keytool`/`openssl pkcs12`.
- Go `flag` quirks (e.g., `-flag=value`, `--flag`) are easy to get slightly
  wrong; port upstream's test cases for flag parsing.

## References

- Repo: https://github.com/FiloSottile/mkcert
- README advanced topics: `-client`, `-ecdsa`, `-pkcs12`, `-csr`, S/MIME,
  `TRUST_STORES`, `CAROOT`
- Source files to mirror behavior from: `main.go`, `truststore_*.go`
