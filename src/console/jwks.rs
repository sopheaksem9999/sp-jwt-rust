//! `sp-jwt:jwks`: print (or write) the JWKS the route serves.

use std::path::Path;

use laravel::console::{Console, clap};
use laravel::container::Inject;

use crate::signing::{JwksFormatter, SigningKeyRepository};

/// Print the public JWKS as JSON.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:jwks", visible_alias = "sp-jwt-auth:jwks")]
pub(crate) struct Jwks {
    /// Write the JSON to this file instead of printing it.
    #[arg(long)]
    output: Option<String>,
    /// Indent the JSON.
    #[arg(long)]
    pretty: bool,
    /// List only the active key.
    #[arg(long)]
    active_only: bool,
}

#[laravel::console::command]
impl Jwks {
    async fn handle(
        self,
        console: &mut Console,
        repo: Inject<dyn SigningKeyRepository>,
    ) -> laravel::Result<u8> {
        let set = repo
            .public_keys(self.active_only)
            .and_then(|keys| JwksFormatter::format(&keys));
        let json = match set {
            Ok(value) if self.pretty => serde_json::to_string_pretty(&value),
            Ok(value) => serde_json::to_string(&value),
            Err(_) => {
                console.error("The key set is unavailable.");
                return Ok(1);
            }
        };
        let Ok(json) = json else {
            console.error("The key set could not be encoded.");
            return Ok(1);
        };
        match &self.output {
            Some(path) => {
                if std::fs::write(Path::new(path), format!("{json}\n")).is_err() {
                    console.error("Unable to write the output file.");
                    return Ok(1);
                }
                console.info("Wrote the JWKS.");
            }
            None => console.line(json),
        }
        Ok(0)
    }
}
