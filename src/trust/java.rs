//! Java trust store support via `keytool` when JAVA_HOME is set.

use std::path::Path;
use std::process::Command;

use super::{
    TrustCtx, binary_exists, bytes_contains, command_with_sudo, fatal_if_cmd_err, path_exists,
    run_command,
};
use sha1::Digest;

pub struct JavaEnv {
    pub has_java: bool,
    pub has_keytool: bool,
    pub java_home: String,
    pub keytool_path: String,
    pub cacerts_path: String,
}

pub fn java_env() -> JavaEnv {
    let keytool_rel = if cfg!(windows) {
        "bin/keytool.exe"
    } else {
        "bin/keytool"
    };
    let mut env = JavaEnv {
        has_java: false,
        has_keytool: false,
        java_home: String::new(),
        keytool_path: keytool_rel.to_string(),
        cacerts_path: String::new(),
    };
    let v = std::env::var("JAVA_HOME").unwrap_or_default();
    if v.is_empty() {
        return env;
    }
    env.has_java = true;
    env.java_home = v.clone();
    let kt = Path::new(&v).join(keytool_rel);
    if path_exists(&kt) {
        env.has_keytool = true;
        env.keytool_path = kt.to_string_lossy().into_owned();
    }
    let cacerts1 = Path::new(&v).join("lib").join("security").join("cacerts");
    if path_exists(&cacerts1) {
        env.cacerts_path = cacerts1.to_string_lossy().into_owned();
    }
    let cacerts2 = Path::new(&v)
        .join("jre")
        .join("lib")
        .join("security")
        .join("cacerts");
    if path_exists(&cacerts2) {
        env.cacerts_path = cacerts2.to_string_lossy().into_owned();
    }
    env
}

pub fn has_java() -> bool {
    java_env().has_java
}

pub fn has_keytool() -> bool {
    java_env().has_keytool
}

fn upper_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

pub fn check_java(ctx: &TrustCtx) -> bool {
    let env = java_env();
    if !env.has_keytool {
        return false;
    }
    let mut cmd = Command::new(&env.keytool_path);
    cmd.args([
        "-list",
        "-keystore",
        &env.cacerts_path,
        "-storepass",
        "changeit",
    ]);
    let (ok, err, out) = run_command(&mut cmd);
    fatal_if_cmd_err(ok, err.as_ref(), "keytool -list", &out);
    // Drop ':' separators from the fingerprint output.
    let cleaned: Vec<u8> = out.into_iter().filter(|&b| b != b':').collect();
    let fp1 = upper_hex(&sha1::Sha1::digest(&ctx.ca_cert_der));
    let fp256 = upper_hex(&sha2::Sha256::digest(&ctx.ca_cert_der));
    bytes_contains(&cleaned, fp1.as_bytes()) || bytes_contains(&cleaned, fp256.as_bytes())
}

fn run_keytool(env: &JavaEnv, args: &[String], desc: &str) -> Vec<u8> {
    let mut cmd = Command::new(&env.keytool_path);
    cmd.args(args);
    let (ok, err, out) = run_command(&mut cmd);
    if !ok
        && !cfg!(windows)
        && bytes_contains(&out, b"java.io.FileNotFoundException")
        && binary_exists("sudo")
    {
        let mut argv = vec![env.keytool_path.clone()];
        argv.extend(args.iter().cloned());
        let mut c2 = command_with_sudo(&argv);
        c2.env_clear();
        c2.env("JAVA_HOME", &env.java_home);
        let (ok2, err2, out2) = run_command(&mut c2);
        fatal_if_cmd_err(ok2, err2.as_ref(), desc, &out2);
        return out2;
    }
    fatal_if_cmd_err(ok, err.as_ref(), desc, &out);
    out
}

pub fn install_java(ctx: &TrustCtx) {
    let env = java_env();
    let args = vec![
        "-importcert".to_string(),
        "-noprompt".into(),
        "-keystore".into(),
        env.cacerts_path.clone(),
        "-storepass".into(),
        "changeit".into(),
        "-file".into(),
        ctx.root_ca_path(),
        "-alias".into(),
        ctx.ca_unique_name.clone(),
    ];
    run_keytool(&env, &args, "keytool -importcert");
}

pub fn uninstall_java(ctx: &TrustCtx) {
    let env = java_env();
    let args = vec![
        "-delete".to_string(),
        "-alias".into(),
        ctx.ca_unique_name.clone(),
        "-keystore".into(),
        env.cacerts_path.clone(),
        "-storepass".into(),
        "changeit".into(),
    ];
    let mut cmd = Command::new(&env.keytool_path);
    cmd.args(&args);
    let (ok, err, out) = run_command(&mut cmd);
    if bytes_contains(&out, b"does not exist") {
        return;
    }
    fatal_if_cmd_err(ok, err.as_ref(), "keytool -delete", &out);
}
