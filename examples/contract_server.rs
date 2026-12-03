//! The contract harness server: `cargo run --features testing --example contract_server --
//! --port 18000 [--print-env]`.
//!
//! Loopback only (`--bind` accepts only an IPv4 loopback address). `--print-env` writes the
//! `SP_CONTRACT_*` lines (they contain a throwaway token and the seeded user's password, so only
//! pass it when you mean to read them) and keeps serving. The signing key is generated at start
//! and never written to disk. Stop it with Ctrl+C or `SIGTERM`.

use sp_jwt_rust::testing::{
    ContractFlags, contract_app_for, parse_contract_args, refuse_production, seed_contract_user,
};

#[tokio::main]
async fn main() {
    if let Err(message) = refuse_production(std::env::var("APP_ENV").ok().as_deref()) {
        eprintln!("contract_server: {message}");
        std::process::exit(2);
    }
    let args = match parse_contract_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("contract_server: {message}");
            eprintln!("usage: contract_server [--port N] [--bind 127.0.0.1] [--print-env]");
            std::process::exit(2);
        }
    };
    let issuer = format!("http://127.0.0.1:{}", args.addr.port());
    let transport = std::env::var("CONTRACT_TRANSPORT").unwrap_or_else(|_| "body".to_owned());
    let app = contract_app_for(ContractFlags::from_env(), &issuer, &transport);
    if args.print_env {
        for line in seed_contract_user(&app).await.lines() {
            println!("{line}");
        }
        // The gate stops reading the credentials at this line.
        println!("SP_CONTRACT_END=1");
    }
    eprintln!("contract_server: listening on http://{}", args.addr);
    if let Err(error) = app.serve(args.addr).await {
        eprintln!("contract_server: {error}");
        std::process::exit(1);
    }
}
