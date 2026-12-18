# Parity record: mkcert-rs vs Go mkcert v1.4.4

Oracle: Go mkcert v1.4.4 built from source (`scripts/fetch-oracle.sh`) on
Windows amd64, rustc 1.100.1. The main differential matrix is
`tests/fixtures/parity_check.py`; the narrow, CI-friendly gate is
`tests/parity_oracle.rs` (`ORACLE_BIN` gated) plus the always-on golden tests
in `tests/cli_parity.rs`.

## Verified

`python tests/fixtures/parity_check.py <rust-bin> <oracle-bin> <work-dir>`
with `P12DUMP` pointing at `tests/fixtures/p12dump` reports **ALL PASS** for 32
scenarios. For each scenario both binaries run in separate work folders and
CAROOTs with the same arguments, and the script compares exit code, stdout,
stderr (expiry date normalized), created file names, and the parsed
certificate text from `openssl x509 -text` (modulus, serial, signature value,
key identifiers normalized). Covered cases:

- CLI: no args, `-version`, `-help`, `-h`, unknown flag, missing value,
  invalid boolean, bad syntax, `-CAROOT` with `-install`, `-install` +
  `-uninstall`, `-csr` conflicts and extra args.
- Certificates: multi-name (DNS, IPv4, wildcard, email), single name,
  `-ecdsa`, `-client`, wildcard, second-level wildcard warning, IPv6, URL
  name, email-only (S/MIME), custom `-cert-file`/`-key-file`, same cert and
  key file, `-pkcs12`, `-pkcs12 -client` with two names, mixed case, IDN
  (`bücher.example`), invalid names with spaces, flags hidden behind names.
- CSR: RSA CSR with SAN created by `openssl req`; `-cert-file` with `-csr`.
- PKCS #12: the `.p12` from each binary is decoded with the same Go library
  upstream uses (`software.sslmate.com/src/go-pkcs12` v0.2.0, password
  `changeit`) by `tests/fixtures/p12dump`; the printed leaf subject, issuer,
  SANs, EKU, CA chain and key type match.
- Cross-trust: Go mkcert reads a CA made by the Rust port and issues a leaf;
  the Rust port reads a CA made by Go and issues a leaf. Both succeed without
  creating a new CA.
- Unit tests: RFC 2268 RC2 test vectors (including a 16-byte-key vector from
  go-pkcs12's internal rc2), KDF determinism, Go `flag` parsing, hostname
  regexp, SAN ordering, time arithmetic.

## Not verified on this host (see the spec's M3/M4)

- Real OS trust-store changes (`-install` / `-uninstall`) were **not** run,
  because they change the host's certificate store. The Windows CryptoAPI
  code (`src/trust/windows.rs`) follows upstream call-for-call but its
  end-to-end run is left to a dedicated CI job or a manual run.
- Linux system store, NSS and Java trust paths were not compiled or run on
  this Windows host (they are `cfg(target_os = "linux")` / runtime-detected).
- macOS trust path is a simplified version: it uses
  `security add-trusted-cert` / `remove-trusted-cert` and does not rewrite the
  trust-settings plist like upstream.

## Known small differences

- **`check_platform`**: upstream calls `x509.Certificate.Verify` against the
  loaded system roots. On Windows this port checks the CurrentUser `ROOT`
  store for the CA serial number; on Linux it checks the anchor file. Same
  user-visible result for normal installs; a CA installed by other means
  with a different serial layout could differ.
- **Windows uninstall** deletes certificates whose serial number matches
  (same as upstream), not by raw bytes.
- **IDNA**: ASCII names bypass IDNA (as upstream does). Non-ASCII names use
  the Rust `idna` crate (UTS #46) instead of the 2022 `x/net/idna` tables.
  Normal IDNs (`bücher.example`) match. Rare mappings (for example `ß`) may
  produce a different punycode label.
- **Email / URI classification**: `mail.ParseAddress` and `url.Parse` are
  approximated for ordinary addresses and URLs. Exotic forms (quoted local
  parts with escapes, unusual URL schemes) can be classified differently.
- **CSR error strings** for malformed DER and unsupported algorithms use the
  same prefixes (`ERROR: failed to parse the CSR: ...`,
  `ERROR: invalid CSR signature: ...`) but the inner Go error text is not
  copied word for word; the happy path and the PEM-level errors match exactly.
- **ECDSA signatures** are deterministic (RFC 6979) instead of randomized;
  certificates are still valid and byte-level parity is impossible anyway
  (random keys, serials).
- **Random serial numbers** are always non-zero 128-bit values; upstream can
  theoretically emit zero or shorter serials with probability ~2^-128.

## Deliberate limits (from the spec)

- Private keys and serial numbers are random; parity is checked on parsed
  fields, not on bytes.
- Live browsers and mobile devices are out of scope; NSS and Java are tested
  with temporary databases when those tools are available.
