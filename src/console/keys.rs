//! `sp-jwt:keys`: generate, rotate, retire or revoke a signing key.
//!
//! Key files are written through [`super::fs`] (create-only, `0600` from creation, no symlinks,
//! nothing outside the project root). `.env` is only touched with `--write-env`, and then only
//! to add keys that are not assigned yet. The private key is never printed unless
//! `--print-private-key` is given, and then only in an environment on the allow-list
//! ([`crate::config::AppEnv::allows_test_mode`]).

use std::path::{Path, PathBuf};
use std::str::FromStr;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use rand::Rng;

use super::ProjectRoot;
use super::env_file::EnvFile;
use super::fs::{FsError, PairFile, write_secret_pair};
use crate::config::AppEnv;
use crate::provider::SpJwtServices;
use crate::secret::Secret;
use crate::signing::{SigningKeyRepository, SpAlgorithm, generate_pair, valid_kid};

/// Generate, rotate, retire or revoke a signing key.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:keys", visible_alias = "sp-jwt-auth:keys")]
pub(crate) struct Keys {
    /// Generate a new signing key pair.
    #[arg(long)]
    generate: bool,
    /// Generate a new key pair and print the env changes that demote the active key to previous.
    #[arg(long)]
    rotate: bool,
    /// Print how to retire `--kid` (its tokens stay valid until they expire).
    #[arg(long)]
    retire: bool,
    /// Print how to revoke `--kid` (tokens signed with it are rejected).
    #[arg(long)]
    revoke: bool,
    /// Replace existing key files (atomically) instead of refusing.
    #[arg(long)]
    force: bool,
    /// Key identifier (default: `YYYY-MM-<random>`); required for `--retire` and `--revoke`.
    #[arg(long)]
    kid: Option<String>,
    /// Accepted for PHP compatibility; `--revoke` always means compromised.
    #[arg(long)]
    compromised: bool,
    /// Signing algorithm (default: the configured one).
    #[arg(long)]
    algorithm: Option<String>,
    /// Directory (under the project root) the key files are written to.
    #[arg(long, default_value = "storage")]
    path: String,
    /// Use the `.pem` extension instead of `.key`.
    #[arg(long)]
    pem: bool,
    /// Append the missing `SP_JWT_*` key lines to `.env` (never overwrites an existing value).
    #[arg(long)]
    write_env: bool,
    /// Do not update `.env` (PHP flag; `.env` is untouched unless `--write-env` is given, and
    /// this flag wins over it).
    #[arg(long)]
    no_write_env: bool,
    /// Print the private key to stdout, once (only in local/testing/dev/development).
    #[arg(long)]
    print_private_key: bool,
}

/// `YYYY-MM` of a unix timestamp (proleptic Gregorian, days-from-civil inverse).
fn year_month(now: i64) -> String {
    let z = now.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}")
}

fn random_suffix() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rngs::OsRng;
    (0..8)
        .map(|_| char::from(CHARS[rng.gen_range(0..CHARS.len())]))
        .collect()
}

fn secret_error(console: &mut Console, error: FsError) {
    console.error(match error {
        FsError::Escape => "--path must stay inside the project root.",
        FsError::Symlink => "Refusing to follow a symlink.",
        FsError::Exists => {
            "Key files already exist for this key id; use --force or choose another --kid."
        }
        FsError::Invalid => "Unable to use that path.",
        FsError::Io => "Unable to write the key files.",
    });
}

/// `path` as it goes into `.env`: relative to the project root, forward slashes.
/// A key path as written to `.env`: relative to the root when the root is the working
/// directory, absolute otherwise.
fn env_path_value(root: &Path, file: &Path) -> String {
    let same_dir = match (std::env::current_dir(), root.canonicalize()) {
        (Ok(cwd), Ok(root)) => cwd.canonicalize().is_ok_and(|cwd| cwd == root),
        _ => false,
    };
    if same_dir {
        relative(root, file)
    } else {
        file.to_string_lossy().into_owned()
    }
}

fn relative(root: &Path, path: &Path) -> String {
    let base = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    path.strip_prefix(&base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[laravel::console::command]
impl Keys {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        repo: Inject<dyn SigningKeyRepository>,
        root: Inject<ProjectRoot>,
        env: Inject<AppEnv>,
    ) -> laravel::Result<u8> {
        let generating = self.generate || self.rotate;
        let lifecycle = self.retire || self.revoke;
        if !generating && !lifecycle {
            console.error("Choose --generate, --rotate, --retire or --revoke.");
            return Ok(1);
        }
        if generating && lifecycle || self.retire && self.revoke {
            console.error("Choose one of --generate/--rotate, --retire or --revoke.");
            return Ok(1);
        }
        if lifecycle {
            let Some(kid) = self.kid.as_deref().filter(|k| valid_kid(k)) else {
                console.error("--kid is required (1-100 characters of A-Z a-z 0-9 . _ : -).");
                return Ok(1);
            };
            if self.revoke {
                console.line(format!(
                    "Add [{kid}] to SP_JWT_COMPROMISED_KIDS (or set its state to \"compromised\" in keys.items) immediately."
                ));
                console.line(
                    "Tokens signed with it are rejected and the key is removed from the JWKS.",
                );
            } else {
                console.line(format!(
                    "Remove [{kid}] from the active key and add it to SP_JWT_PREVIOUS_KIDS (or set its state to \"previous\" in keys.items)."
                ));
                console.line("Tokens signed with a retired key remain valid until they expire.");
            }
            repo.flush();
            return Ok(0);
        }

        let options = KeyGen {
            rotate: self.rotate,
            force: self.force,
            kid: self.kid.as_deref(),
            algorithm: self.algorithm.as_deref(),
            path: &self.path,
            pem: self.pem,
            write_env: self.write_env && !self.no_write_env,
            print_private_key: self.print_private_key,
        };
        Ok(
            match generate_keys(console, &options, &services, &*repo, &root, &env) {
                Ok(_) => 0,
                Err(code) => code,
            },
        )
    }
}

/// What `generate_keys` is asked to do (the flags of `sp-jwt:keys`, shared with `install` and
/// `setup`).
pub(super) struct KeyGen<'a> {
    pub rotate: bool,
    pub force: bool,
    pub kid: Option<&'a str>,
    pub algorithm: Option<&'a str>,
    pub path: &'a str,
    pub pem: bool,
    pub write_env: bool,
    pub print_private_key: bool,
}

/// What was generated (absolute paths; the secret itself is not part of it).
pub(super) struct Generated {
    pub kid: String,
    pub private_path: PathBuf,
    pub public_path: PathBuf,
    pub algorithm: SpAlgorithm,
    /// This run added the active kid and both key paths to `.env` (so the next start of the
    /// application picks the new key up).
    pub env_added_keys: bool,
}

/// Generates one key pair, prints the env lines and, with `write_env`, adds the missing ones to
/// `.env`. `Err(code)` is the exit code of a refusal or failure (already reported).
pub(super) fn generate_keys(
    console: &mut Console,
    options: &KeyGen<'_>,
    services: &SpJwtServices,
    repo: &dyn SigningKeyRepository,
    root: &ProjectRoot,
    env: &AppEnv,
) -> Result<Generated, u8> {
    let wanted = options
        .algorithm
        .unwrap_or(services.config.algorithm.as_str());
    let Ok(algorithm) = SpAlgorithm::from_str(wanted) else {
        console.error("--algorithm must be one of RS256, RS384, RS512, ES256, ES384, EdDSA.");
        return Err(1);
    };
    let kid = options.kid.map(str::to_owned).unwrap_or_else(|| {
        format!(
            "{}-{}",
            year_month(services.clock.now_unix()),
            random_suffix()
        )
    });
    if !valid_kid(&kid) {
        console.error("--kid must be 1-100 characters of A-Z a-z 0-9 . _ : -");
        return Err(1);
    }
    if options.print_private_key && !env.allows_test_mode() {
        // An allow-list: only local, testing, dev and development print a private key.
        console.error(
                "--print-private-key is only available when APP_ENV is local, testing, dev or development; read the key file instead.",
            );
        return Err(1);
    }
    let env_path: PathBuf = root.0.join(".env");
    if options.write_env {
        // Fail before generating anything when `.env` cannot be used.
        if let Err(error) = EnvFile::has_key(&env_path, "SP_JWT_ACTIVE_KID") {
            console.error(format!("Unable to use .env: {error}."));
            return Err(1);
        }
    }

    let ext = if options.pem { "pem" } else { "key" };
    let dir = Path::new(options.path);
    let private_rel = dir.join(format!("jwt-private-{kid}.{ext}"));
    let public_rel = dir.join(format!("jwt-public-{kid}.{ext}"));
    let Ok(pair) = generate_pair(algorithm) else {
        console.error("Unable to generate the key pair.");
        return Err(1);
    };
    let (private_path, public_path) = match write_secret_pair(
        &root.0,
        &PairFile {
            rel: &private_rel,
            bytes: pair.private_pem.expose().as_bytes(),
            mode: 0o600,
        },
        &PairFile {
            rel: &public_rel,
            bytes: pair.public_pem.as_bytes(),
            mode: 0o644,
        },
        options.force,
    ) {
        Ok(paths) => paths,
        Err(error) => {
            secret_error(console, error);
            return Err(1);
        }
    };
    let (private_shown, public_shown) = (
        relative(&root.0, &private_path),
        relative(&root.0, &public_path),
    );

    console.info(format!("Generated key pair for kid [{kid}]."));
    console.line(format!("  Private: {private_shown}"));
    console.line(format!("  Public:  {public_shown}"));
    console.line("");
    let lines = [
        ("SP_JWT_ACTIVE_KID", kid.clone()),
        ("SP_JWT_PRIVATE_KEY_PATH", private_shown),
        ("SP_JWT_PUBLIC_KEY_PATH", public_shown),
        ("SP_JWT_ALGORITHM", algorithm.as_str().to_owned()),
    ];
    for (name, value) in &lines {
        console.line(format!("{name}={value}"));
    }

    if options.rotate {
        let keys = &services.config.keys;
        let mut previous: Vec<String> = Vec::new();
        if let Some(old) = keys.active_kid.as_deref().filter(|k| !k.trim().is_empty()) {
            previous.push(old.to_owned());
        }
        for kid_in_list in &keys.previous_kids {
            if !previous.contains(kid_in_list) {
                previous.push(kid_in_list.clone());
            }
        }
        console.line(format!("SP_JWT_PREVIOUS_KIDS={}", previous.join(",")));
        console.line("");
        console.line(
                "Keep the retired key's files configured (keys.items) so tokens it signed stay valid until they expire.",
            );
        repo.flush();
    }

    let mut status = 0;
    let mut env_added_keys = false;
    if options.write_env {
        let (mut added, mut kept) = (Vec::new(), Vec::new());
        // The runtime opens key paths relative to the working directory, not APP_BASE_PATH:
        // when the two differ the paths written to `.env` must be absolute.
        let env_lines = [
            ("SP_JWT_ACTIVE_KID", kid.clone()),
            (
                "SP_JWT_PRIVATE_KEY_PATH",
                env_path_value(&root.0, &private_path),
            ),
            (
                "SP_JWT_PUBLIC_KEY_PATH",
                env_path_value(&root.0, &public_path),
            ),
            ("SP_JWT_ALGORITHM", algorithm.as_str().to_owned()),
        ];
        for (name, value) in &env_lines {
            match EnvFile::put_if_absent(&env_path, name, &Secret::new(value.clone())) {
                Ok(true) => added.push(*name),
                Ok(false) => kept.push(*name),
                Err(error) => {
                    console.error(format!(
                        "The key files were written but .env was not fully updated: {error}."
                    ));
                    status = 1;
                    break;
                }
            }
        }
        env_added_keys = status == 0
            && [
                "SP_JWT_ACTIVE_KID",
                "SP_JWT_PRIVATE_KEY_PATH",
                "SP_JWT_PUBLIC_KEY_PATH",
            ]
            .iter()
            .all(|name| added.contains(name));
        if !added.is_empty() {
            console.info(format!("Added to .env: {}.", added.join(", ")));
        }
        if !kept.is_empty() {
            console.warn(format!(
                "Already set in .env, left unchanged (edit them yourself): {}.",
                kept.join(", ")
            ));
        }
    }

    if options.print_private_key {
        console.warn(
                "Printing the private key to stdout once. Treat it as a secret: do not log or share this output.",
            );
        console.line(pair.private_pem.expose().trim_end());
    }
    if status != 0 {
        return Err(status);
    }
    Ok(Generated {
        kid,
        private_path,
        public_path,
        algorithm,
        env_added_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_paths_are_relative_only_when_the_root_is_the_working_directory() {
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        let file = cwd.join("storage/jwt-private-k.key");
        assert_eq!(env_path_value(&cwd, &file), "storage/jwt-private-k.key");
        assert_eq!(
            env_path_value(Path::new("."), &file),
            "storage/jwt-private-k.key"
        );
        let other = tempfile::tempdir().unwrap();
        let elsewhere = other.path().canonicalize().unwrap().join("storage/k.key");
        assert_eq!(
            env_path_value(other.path(), &elsewhere),
            elsewhere.to_string_lossy()
        );
    }
}
