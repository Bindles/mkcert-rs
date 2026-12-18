fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = mkcert_rs::run::main_with_args(&args);
    std::process::exit(code);
}
