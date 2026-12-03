//! `sp-jwt:*` console commands. Output names settings (keys, counts); it never prints an
//! environment value, key or token. Commands are registered here and nowhere else:
//! [`register_commands`] gets one line per command, behind its Cargo feature.

use laravel::console::{Commands, Console, clap};
use laravel::container::Inject;

use crate::config::AppEnv;
use crate::provider::SpJwtServices;

#[cfg(feature = "jwks")]
mod jwks;
mod keys;
pub mod validate;

use validate::{BoundServices, ValidationContext, validation_report};

pub fn register_commands(commands: &mut Commands) {
    commands.add::<Validate>();
    commands.add::<keys::Keys>();
    #[cfg(feature = "jwks")]
    commands.add::<jwks::Jwks>();
}

/// Verify the keys, hash keys, store and configuration (never prints a value).
#[derive(clap::Parser)]
#[command(name = "sp-jwt:validate")]
pub(crate) struct Validate {
    /// Print `{"status","errors","warnings"}` as JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl Validate {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        env: Inject<AppEnv>,
        bound: Inject<BoundServices>,
    ) -> laravel::Result<u8> {
        let report = validation_report(&ValidationContext {
            cfg: &services.config,
            env: &env,
            store_kind: services.config.store,
            bound: &bound,
        });
        if self.json {
            console.line(report.to_json().to_string());
        } else {
            console.info("Validating the sp-jwt-rust setup...");
            for w in &report.warnings {
                console.warn(format!("{}: {}", w.key, w.message));
            }
            for e in &report.errors {
                console.error(format!("{}: {}", e.key, e.message));
            }
            if report.is_ok() {
                console.line("[ok] configuration is valid");
            }
        }
        Ok(u8::from(!report.is_ok()))
    }
}
