# mkcert-rs

A Rust port of [mkcert](https://github.com/FiloSottile/mkcert) **v1.4.4**:
a small tool that makes locally-trusted development certificates.

It keeps the upstream command line, messages, CA folder layout, certificate
properties, PKCS #12 output and trust-store behavior. It uses no Go runtime
and no OpenSSL command for certificate generation, CSR handling or PKCS #12.

- Catalog: [`../CATALOG.md`](../CATALOG.md) (rank #19, Wave 1)
- Spec: [`docs/SPEC.md`](docs/SPEC.md)
- Parity record: [`PARITY.md`](PARITY.md)

## Build, run, test

```sh
cargo build --release
./target/release/mkcert -help
cargo test
```

Parity against the Go oracle:

```sh
scripts/fetch-oracle.sh          # clones v1.4.4 and builds the Go binary (needs Go)
scripts/run-parity.sh            # ORACLE_BIN=... cargo test + wider Python matrix
```

The oracle tests are skipped when `ORACLE_BIN` is not set. The golden CLI tests
(`tests/cli_parity.rs`) always run and use files captured from v1.4.4.

## What is implemented

| Area | Status |
|---|---|
| Go `flag` parsing, help/usage/error texts, exit codes | done |
| `CAROOT`, platform default CA folder, `-CAROOT` | done |
| CA create/load (`rootCA.pem`, `rootCA-key.pem`, keyless mode) | done |
| Leaf certificates: RSA 2048 / ECDSA P-256, DNS / IP / email / URI SANs, wildcards, IDN | done |
| `-client`, `-pkcs12`, `-csr`, S/MIME email names, custom output files | done |
| Default file names (multi-name `+N`, `-client`, wildcard and `:` replacement) | done |
| PKCS #12 legacy encoder (RC2-40 + 3DES + SHA-1 MAC, password `changeit`) | done, pure Rust |
| Trust stores: Windows CryptoAPI (CurrentUser Root) | done |
| Trust stores: Linux system anchors, NSS (Firefox/Chrome), Java (`JAVA_HOME`) | implemented on the Linux path, not run on this Windows host |
| Trust stores: macOS `security` | basic version, not run here |
| `-install` / `-uninstall` flows and messages | implemented; real OS-store changes were not run here (see `PARITY.md`) |

## Source layout

| Path | Content |
|---|---|
| `src/cli.rs` | Go `flag` parser, usage texts, `go_quote` |
| `src/der.rs` | DER writer/reader, OID and time encoding |
| `src/pem.rs` | PEM encode/decode |
| `src/keys.rs` | RSA / ECDSA P-256 keys, SPKI, signing |
| `src/cert.rs` | CA and leaf certificate building, parsing, extensions |
| `src/csr.rs` | PKCS #10 parsing and signature verification |
| `src/pkcs12.rs` | PKCS #12 encoder, RC2 (RFC 2268), KDF (RFC 7292), 3DES-CBC, HMAC-SHA1 |
| `src/paths.rs` | CAROOT resolution, `user@hostname (Full Name)` |
| `src/trust/` | Trust store backends (Windows, Linux, macOS, NSS, Java) |
| `src/run.rs` | Command flow matching upstream `main.go` / `cert.go` |
| `tests/cli_parity.rs` | Golden CLI tests against committed oracle output |
| `tests/parity_oracle.rs` | Differential tests gated by `ORACLE_BIN` |
| `tests/fixtures/` | Golden files, `parity_check.py` matrix, `p12dump` Go helper |
