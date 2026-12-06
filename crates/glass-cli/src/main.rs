use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("glassproxy {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    println!(
        "glassproxy {} — CLI & Headless Daemon for GlassProxy (workspace bootstrap)",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::SUCCESS
}
