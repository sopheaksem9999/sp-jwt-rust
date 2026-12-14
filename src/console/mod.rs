//! `sp-jwt:*` console commands. Output names settings (keys, counts); it never prints an
//! environment value, key or token. Commands are registered here and nowhere else:
//! [`register_commands`] gets one line per command, behind its Cargo feature.
//!
//! Not ported from the PHP package (deliberate):
//! - `agent-init`, the alias of `sp-jwt-auth:agent`: use `sp-jwt:agent`.
//! - `validate --fix` and `AuthConfigPatcher`: they rewrite the host's `config/auth.php`; a
//!   Rust host wires the guard in code (`Authenticate::via::<JwtGuard>()`), so there is
//!   nothing to patch, and a command that edits source files is a larger risk than value.
//! - `vendor:publish`: there is no published config; configuration is `SP_JWT_*` environment
//!   variables and `SpJwtConfig`.
//! - `SchemaColumnCache`: a PHP-only cache of the schema's columns; migrations here are typed.

use laravel::console::{Commands, Console, clap};
use laravel::container::Inject;

use crate::config::AppEnv;
use crate::provider::SpJwtServices;

mod agent;
pub mod batch;
mod boost;
pub mod env_file;
pub mod fs;
mod install;
#[cfg(feature = "jwks")]
mod jwks;
mod keys;
pub mod mcp;
mod prune;
#[cfg(feature = "devices")]
mod prune_devices;
mod setup;
pub mod validate;

use validate::{BoundServices, ValidationContext, validation_report_with_db};

/// The application's root directory (`APP_BASE_PATH`, default `.`): the only place the file
/// commands (`keys`, `install`, `setup`, `agent`, `boost`) write to.
#[derive(Debug, Clone)]
pub struct ProjectRoot(pub std::path::PathBuf);

pub fn register_commands(commands: &mut Commands) {
    commands.add::<Validate>();
    commands.add::<keys::Keys>();
    commands.add::<install::Install>();
    commands.add::<setup::Setup>();
    commands.add::<prune::Prune>();
    commands.add::<mcp::Mcp>();
    commands.add::<boost::Boost>();
    commands.add::<agent::Agent>();
    #[cfg(feature = "devices")]
    commands.add::<prune_devices::PruneDevices>();
    #[cfg(feature = "jwks")]
    commands.add::<jwks::Jwks>();
}

/// Verify the keys, hash keys, store and configuration (never prints a value).
#[derive(clap::Parser)]
#[command(name = "sp-jwt:validate", visible_alias = "sp-jwt-auth:validate")]
pub(crate) struct Validate {
    /// Print `{"status","errors","warnings"}` as JSON.
    #[arg(long)]
    json: bool,
    /// Accepted for PHP compatibility; a no-op (nothing is published or patched here).
    #[arg(long)]
    fix: bool,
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
        let report = validation_report_with_db(&ValidationContext {
            cfg: &services.config,
            env: &env,
            store_kind: services.config.store,
            bound: &bound,
        })
        .await;
        if self.fix && !self.json {
            console.info(
                "--fix: nothing to publish (migrations are embedded, configuration is SP_JWT_* variables) and no config/auth.php to patch; validating only.",
            );
        }
        print_report(console, &report, self.json);
        Ok(u8::from(!report.is_ok()))
    }
}

/// Prints a validation report: JSON on stdout with `json`, else warnings and errors on stderr
/// and the verdict on stdout. Messages name config keys only.
pub(crate) fn print_report(console: &mut Console, report: &validate::ValidationReport, json: bool) {
    if json {
        console.line(report.to_json().to_string());
        return;
    }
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

/// Names of the migrations this package registered with the host migrator (`sp-jwt:install`
/// lists them).
#[derive(Debug, Clone)]
pub struct PackageMigrations(pub Vec<&'static str>);
