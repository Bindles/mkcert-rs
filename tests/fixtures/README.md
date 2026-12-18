# Test fixtures

- `golden/` — CLI outputs captured from the Go mkcert v1.4.4 binary on Windows
  amd64: `<case>.stdout`, `<case>.stderr`, `<case>.code`. `tests/cli_parity.rs`
  checks the Rust binary against these files. `gen_multi.stderr` has the expiry
  date replaced by `<DATE>`.
- `parity_check.py` — wider differential matrix. It runs the Rust binary and
  the Go oracle in separate work folders and CAROOTs and compares exit code,
  stdout, normalized stderr, file names and `openssl x509 -text` properties.
  For PKCS #12 files it runs `p12dump` (Go decoder) when `P12DUMP` is set.
  Usage: `python parity_check.py <rust-bin> <oracle-bin> <work-dir>`.
- `p12dump/` — small Go helper that decodes `.p12` files with
  `software.sslmate.com/src/go-pkcs12` v0.2.0 (the library upstream mkcert
  uses) and prints the chain and key type.

## How the golden files were made

```sh
git clone --depth 1 --branch v1.4.4 https://github.com/FiloSottile/mkcert.git
(cd mkcert && go build -ldflags "-X main.Version=v1.4.4" -o mkcert .)
# then run each CLI case with CAROOT=<temp> and TRUST_STORES=nss and save
# stdout, stderr and the exit code into golden/.
```

Regenerate with any script that follows the same recipe; the golden files are
platform-independent for these cases (paths are not printed).
