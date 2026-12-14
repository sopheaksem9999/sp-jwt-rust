//! `sp-jwt:setup`: install, check the refresh hash key and the request guard, then validate.
//!
//! `.env` is only touched with `--write-env`, and then only to add `SP_JWT_REFRESH_HASH_KEY`
//! (64 random hex characters, never printed) when `.env` does not assign it yet. The validation
//! at the end looks at the configuration loaded when the process started, patched in memory
//! with what this run wrote to `.env`, so a first-time setup ends green instead of reporting
//! the keys it just created as missing.

use laravel::console::{Console, clap};
use laravel::container::Inject;
use rand::RngCore;

use super::env_file::EnvFile;
use super::install::report_migrations;
use super::keys::{KeyGen, generate_keys};
use super::validate::{BoundServices, ValidationContext, validation_report};
use super::{PackageMigrations, ProjectRoot, print_report};
use crate::config::{AppEnv, SpKeyItemConfig};
use crate::provider::SpJwtServices;
use crate::secret::Secret;
use crate::security::MIN_HASH_KEY_BYTES;
use crate::signing::SigningKeyRepository;

const HASH_KEY_ENV: &str = "SP_JWT_REFRESH_HASH_KEY";

/// Install, check the hash key and the guard, then validate.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:setup", visible_alias = "sp-jwt-auth:setup")]
pub(crate) struct Setup {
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
    /// Add the missing key lines and the refresh hash key to `.env`.
    #[arg(long)]
    write_env: bool,
    /// Do not list the package migrations (PHP flag: do not publish them).
    #[arg(long)]
    skip_migrations: bool,
    /// Do not check the request guard (PHP flag: do not patch `config/auth.php`).
    #[arg(long)]
    skip_auth_guard: bool,
}

fn random_hex_key() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[laravel::console::command]
impl Setup {
    #[allow(clippy::too_many_arguments)]
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        repo: Inject<dyn SigningKeyRepository>,
        root: Inject<ProjectRoot>,
        env: Inject<AppEnv>,
        bound: Inject<BoundServices>,
        migrations: Inject<PackageMigrations>,
    ) -> laravel::Result<u8> {
        if !self.skip_migrations {
            report_migrations(console, &migrations);
        }
        let mut cfg = services.config.clone();

        if self.keys {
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
            match generate_keys(console, &options, &services, &*repo, &root, &env) {
                Ok(done) if done.env_added_keys => {
                    // what the next start of the application will load from `.env`
                    cfg.algorithm = done.algorithm.as_str().to_owned();
                    cfg.keys.active_kid = Some(done.kid.clone());
                    cfg.keys.items.insert(
                        done.kid,
                        SpKeyItemConfig {
                            state: "active".to_owned(),
                            private_key_path: Some(
                                done.private_path.to_string_lossy().into_owned(),
                            ),
                            public_key_path: Some(done.public_path.to_string_lossy().into_owned()),
                            ..SpKeyItemConfig::default()
                        },
                    );
                }
                Ok(_) => {}
                Err(code) => return Ok(code),
            }
        }

        // The refresh hash key.
        let active = cfg.hash_keys.active_id.clone();
        let has_key = cfg
            .hash_keys
            .items
            .get(&active)
            .and_then(|item| item.key.as_ref())
            .is_some_and(|key| key.len() >= MIN_HASH_KEY_BYTES);
        if has_key {
            console.line("[ok] the refresh hash key is configured");
        } else if active != "default" {
            console.warn(
                "hash_keys.active_id names a key that SP_JWT_REFRESH_HASH_KEY cannot define; configure that key yourself.",
            );
        } else if self.write_env {
            let env_path = root.0.join(".env");
            match EnvFile::put_if_absent(&env_path, HASH_KEY_ENV, &Secret::new(random_hex_key())) {
                Ok(true) => {
                    console.info(format!("Added {HASH_KEY_ENV} to .env (not shown)."));
                    // The key is random hex; validation only needs to know it is long enough.
                    if let Some(item) = cfg.hash_keys.items.get_mut(&active) {
                        item.key = Some(Secret::new("0".repeat(64)));
                    }
                }
                Ok(false) => console.warn(format!(
                    "{HASH_KEY_ENV} is already assigned in .env but is not valid in the running configuration (it must be at least {MIN_HASH_KEY_BYTES} bytes); it was left unchanged."
                )),
                Err(error) => {
                    console.error(format!("Unable to update .env: {error}."));
                    return Ok(1);
                }
            }
        } else {
            console.warn(format!(
                "Set {HASH_KEY_ENV} (openssl rand -hex 32) in your environment, or run with --write-env."
            ));
        }

        // The request guard: the service is registered by the provider, but a route only uses
        // it through middleware, which a console command cannot inspect (laravel-rust has no
        // list of route middleware). Without an authenticator the guard authenticates nothing.
        if self.skip_auth_guard {
            // PHP: do not touch the guard configuration.
        } else if services.authenticator.is_some() {
            console.line(format!(
                "[ok] the request guard for the [{}] guard can authenticate (route wiring is the host's and cannot be inspected from the console)",
                cfg.guard
            ));
        } else {
            console.warn(format!(
                "No access-token authenticator is bound for the [{}] guard (a valid refresh hash key is required), so it authenticates nothing. Wire the guard on your routes:",
                cfg.guard
            ));
            console.line("  route.middleware(Authenticate::via::<sp_jwt_rust::JwtGuard>())");
        }

        let report = validation_report(&ValidationContext {
            cfg: &cfg,
            env: &env,
            store_kind: cfg.store,
            bound: &bound,
        });
        print_report(console, &report, false);
        Ok(u8::from(!report.is_ok()))
    }
}
