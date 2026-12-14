//! `sp-jwt:install`: report the registered migrations and, with `--keys`, generate a signing
//! key pair. Nothing is published: the migrations are embedded in the crate and the
//! configuration comes from `SP_JWT_*` variables.

use laravel::console::{Console, clap};
use laravel::container::Inject;

use super::keys::{KeyGen, generate_keys};
use super::{PackageMigrations, ProjectRoot};
use crate::config::AppEnv;
use crate::provider::SpJwtServices;
use crate::signing::SigningKeyRepository;

/// Show the package migrations and optionally generate signing keys.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:install", visible_alias = "sp-jwt-auth:install")]
pub(crate) struct Install {
    /// Also generate a signing key pair.
    #[arg(long)]
    keys: bool,
    /// Signing algorithm for `--keys` (default: the configured one).
    #[arg(long)]
    algorithm: Option<String>,
    /// Directory (under the project root) for `--keys`.
    #[arg(long, default_value = "storage")]
    path: String,
    /// Replace existing key files for `--keys`.
    #[arg(long)]
    force: bool,
    /// Add the missing `SP_JWT_*` key lines to `.env` (with `--keys`).
    #[arg(long)]
    write_env: bool,
}

pub(super) fn report_migrations(console: &mut Console, migrations: &PackageMigrations) {
    console.info(format!(
        "{} package migrations are registered with the host migrator:",
        migrations.0.len()
    ));
    for name in &migrations.0 {
        console.line(format!("  {name}"));
    }
    console.line(
        "Run `migrate` (for example `cargo run -- migrate`) to create the tables. Nothing is published: the migrations are embedded and the configuration is read from SP_JWT_* variables.",
    );
}

#[laravel::console::command]
impl Install {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        repo: Inject<dyn SigningKeyRepository>,
        root: Inject<ProjectRoot>,
        env: Inject<AppEnv>,
        migrations: Inject<PackageMigrations>,
    ) -> laravel::Result<u8> {
        report_migrations(console, &migrations);
        if self.write_env && !self.keys {
            console.error("--write-env needs --keys.");
            return Ok(1);
        }
        if !self.keys {
            return Ok(0);
        }
        let options = KeyGen {
            rotate: false,
            force: self.force,
            kid: None,
            algorithm: self.algorithm.as_deref(),
            path: &self.path,
            pem: false,
            write_env: self.write_env,
            print_private_key: false,
        };
        Ok(
            match generate_keys(console, &options, &services, &*repo, &root, &env) {
                Ok(_) => 0,
                Err(code) => code,
            },
        )
    }
}
