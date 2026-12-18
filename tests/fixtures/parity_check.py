"""Differential CLI parity check: Go mkcert v1.4.4 oracle vs mkcert-rs.

Runs both binaries in isolated temp work dirs and CAROOTs, compares exit code,
stdout and normalized stderr, file names, and certificate properties (via openssl).
Usage: python mkcert_parity_check.py <rust-bin> <oracle-bin> <work-root>
"""
import os
import re
import shutil
import subprocess
import sys

RUST = os.path.abspath(sys.argv[1])
ORACLE = os.path.abspath(sys.argv[2])
ROOT = os.path.abspath(sys.argv[3])
OPENSSL = shutil.which("openssl") or "openssl"
P12DUMP = os.environ.get("P12DUMP", "")

DATE_RE = re.compile(r"It will expire on \d+ [A-Z][a-z]+ \d{4}")
PATH_RE = re.compile(r"(?:[A-Za-z]:)?[\\/][^\s\"']*mkcert[\\/](?:rootCA[^\s\"']*)?")


def rmtree(path):
    import stat

    def onexc(func, p, exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass

    if os.path.exists(path):
        shutil.rmtree(path, onexc=onexc)


def norm(text, caroot):
    text = text.replace("\r\n", "\n")
    text = text.replace(caroot, "<CAROOT>")
    text = text.replace(caroot.replace("\\", "/"), "<CAROOT>")
    text = DATE_RE.sub("It will expire on <DATE>", text)
    return text


def run(binary, args, cwd, caroot, extra_env=None):
    env = dict(os.environ)
    env["CAROOT"] = caroot
    env["TRUST_STORES"] = "nss"
    for k in ("JAVA_HOME",):
        env.pop(k, None)
    if extra_env:
        env.update(extra_env)
    p = subprocess.run([binary] + args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout, p.stderr


def cert_text(path):
    out = subprocess.run([OPENSSL, "x509", "-in", path, "-noout", "-text"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        return "OPENSSL-ERROR " + out.stderr
    lines = []
    skip = False
    for line in out.stdout.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if s.startswith(("Serial Number:", "Not Before", "Not After", "Modulus:", "Exponent:", "Signature Value:")) or ":" in s and re.match(r"^([0-9a-f]{2}:)+[0-9a-f]{2}$", s) or re.match(r"^[0-9a-f]{2}:", s) or "Public-Key:" in s:
            skip = True
            continue
        if s == "":
            skip = False
            continue
        if skip and (s.startswith("SEQUENCE") or s.startswith("SEQUENCE") or s.startswith("30")):
            skip = False
        if skip:
            continue
        # strip base64-ish modulus lines
        if re.match(r"^[0-9a-f:]+$", s) or re.match(r"^[0-9a-f]{2}:", s):
            continue
        lines.append(s)
    text = "\n".join(lines)
    # Normalize OU/CN user names (they are the same host though) and AKI/SKI values
    text = re.sub(r"keyid:[0-9A-F:]+", "keyid:<ID>", text)
    text = re.sub(r"((?:[0-9A-F]{2}:){19}[0-9A-F]{2})", "<20BYTES>", text)
    text = re.sub(r"Serial Number:\s*\n\s*[0-9a-f:]+", "Serial Number: <SN>", text)
    return text


def compare_case(name, args, files_expected=True, setup=None, extra_env=None):
    base = os.path.join(ROOT, name)
    rmtree(base)
    results = {}
    for label, binary in (("rust", RUST), ("go", ORACLE)):
        wd = os.path.join(base, label + "_work")
        cd = os.path.join(base, label + "_caroot")
        os.makedirs(wd)
        os.makedirs(cd)
        if setup:
            setup(wd, cd)
        env = dict(extra_env or {})
        code, out, err = run(binary, args, wd, cd, env)
        files = sorted(f for f in os.listdir(wd) if not (setup and f.startswith("setup")))
        certs = {}
        for f in files:
            p = os.path.join(wd, f)
            if f.endswith(".pem"):
                head = open(p, "rb").read(64)
                if b"BEGIN CERTIFICATE" in head:
                    certs[f] = cert_text(p)
            elif f.endswith(".p12") and P12DUMP:
                p12out = subprocess.run([P12DUMP, p], capture_output=True, text=True, encoding="utf-8", errors="replace")
                certs[f] = p12out.stdout + p12out.stderr
        results[label] = (code, norm(out, cd), norm(err, cd), files, certs, wd, cd)
    r, g = results["rust"], results["go"]
    ok = True
    msgs = []
    if r[0] != g[0]:
        ok = False; msgs.append(f"exit code rust={r[0]} go={g[0]}")
    if r[1] != g[1]:
        ok = False; msgs.append(f"stdout differs:\n--- rust ---\n{r[1]}\n--- go ---\n{g[1]}")
    if r[2] != g[2]:
        ok = False; msgs.append(f"stderr differs:\n--- rust ---\n{r[2]}\n--- go ---\n{g[2]}")
    if r[3] != g[3]:
        ok = False; msgs.append(f"files differ rust={r[3]} go={g[3]}")
    for f in r[4]:
        if f in g[4] and r[4][f] != g[4][f]:
            ok = False; msgs.append(f"cert {f} differs:\n--- rust ---\n{r[4][f]}\n--- go ---\n{g[4][f]}")
    if ok:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}")
        for m in msgs:
            print("   ", m.replace("\n", "\n    "))
    return ok


def setup_csr(wd, cd):
    # Create a CSR with openssl for both runs.
    subprocess.run([OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "setup_key.pem",
                    "-out", "setup_req.csr", "-subj", "/C=US/O=Example/CN=csr.example.org",
                    "-addext", "subjectAltName=DNS:csr.example.org,DNS:www.csr.example.org"],
                   cwd=wd, capture_output=True, check=True)


def main():
    os.makedirs(ROOT, exist_ok=True)
    ok = True
    cases = [
        ("no_args", []),
        ("version", ["-version"]),
        ("help", ["-help"]),
        ("h_help_error", ["-h"]),
        ("unknown_flag", ["-bogus"]),
        ("missing_value", ["-csr"]),
        ("bad_bool", ["-install=maybe"]),
        ("bad_syntax", ["---x"]),
        ("caroot_conflict", ["-CAROOT", "-install"]),
        ("install_uninstall_conflict", ["-install", "-uninstall"]),
        ("csr_conflict", ["-csr", "x.csr", "-ecdsa"]),
        ("csr_extra_args", ["-csr", "x.csr", "example.org"]),
        ("basic_multi", ["example.org", "localhost", "127.0.0.1", "*.example.it", "user@example.com"]),
        ("single", ["example.org"]),
        ("ecdsa", ["-ecdsa", "example.org"]),
        ("client", ["-client", "example.org"]),
        ("wildcard", ["*.example.it"]),
        ("wildcard_second_level", ["*.example"]),
        ("ipv6", ["::1"]),
        ("url_name", ["https://example.com/path"]),
        ("email_only", ["user@example.com"]),
        ("custom_files", ["-cert-file", "c.pem", "-key-file", "k.pem", "example.org"]),
        ("same_file", ["-cert-file", "both.pem", "-key-file", "both.pem", "example.org"]),
        ("pkcs12", ["-pkcs12", "example.org"]),
        ("pkcs12_client_multi", ["-pkcs12", "-client", "example.org", "localhost"]),
        ("lowercase_mixed", ["LocalHost", "Example.ORG"]),
        ("idn", ["bücher.example"]),
        ("invalid_space", ["bad name"]),
        ("invalid_dash", ["-not-a-flag"]),
        ("csr_rsa", ["-csr", "setup_req.csr"], setup_csr),
        ("csr_certfile", ["-csr", "setup_req.csr", "-cert-file", "fromcsr.pem"], setup_csr),
    ]
    for case in cases:
        name, args = case[0], case[1]
        setup = case[2] if len(case) > 2 else None
        ok = compare_case(name, args, setup=setup) and ok

    # Cross-trust: Go oracle uses the CA created by the Rust binary and vice versa.
    base = os.path.join(ROOT, "cross")
    rmtree(base)
    for creator, consumer in (("rust", "go"), ("go", "rust")):
        wd = os.path.join(base, creator + "_work")
        cd = os.path.join(base, creator + "_caroot")
        os.makedirs(wd); os.makedirs(cd)
        b1 = RUST if creator == "rust" else ORACLE
        b2 = ORACLE if creator == "rust" else RUST
        run(b1, ["Example.org"], wd, cd)
        code, out, err = run(b2, ["cross.example.org"], wd, cd)
        good = code == 0 and "Created a new local CA" not in err and os.path.exists(os.path.join(wd, "cross.example.org.pem"))
        print(("PASS" if good else "FAIL") + f" cross_{creator}_ca_used_by_{consumer}")
        if not good:
            print("   ", code, out, err)
            ok = False
    print("RESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
