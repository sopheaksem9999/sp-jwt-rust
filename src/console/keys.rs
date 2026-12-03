//! `sp-jwt:keys`: generate a signing key pair and print the environment changes to apply.
//! It never edits `.env` and never prints the private key (the final option set is owned by
//! SPAPI-48).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use rand::Rng;

use crate::provider::SpJwtServices;
use crate::signing::{SigningKeyRepository, SpAlgorithm, generate_pair, valid_kid};

/// Generate a signing key pair; `--rotate` also prints the env lines that demote the current
/// active key to previous.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:keys")]
pub(crate) struct Keys {
    /// Signing algorithm (default: the configured one).
    #[arg(long)]
    algorithm: Option<String>,
    /// Key identifier (default: `YYYY-MM-<random>`).
    #[arg(long)]
    kid: Option<String>,
    /// Directory the key files are written to.
    #[arg(long, default_value = "storage")]
    path: String,
    /// Print the env changes that make the new key active and the current one previous.
    #[arg(long)]
    rotate: bool,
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

fn write_new(path: &Path, contents: &str, mode: u32) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)?.write_all(contents.as_bytes())
}

#[laravel::console::command]
impl Keys {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        repo: Inject<dyn SigningKeyRepository>,
    ) -> laravel::Result<u8> {
        let wanted = self
            .algorithm
            .as_deref()
            .unwrap_or(services.config.algorithm.as_str());
        let Ok(algorithm) = SpAlgorithm::from_str(wanted) else {
            console.error("--algorithm must be one of RS256, RS384, RS512, ES256, ES384, EdDSA.");
            return Ok(1);
        };
        let kid = self.kid.clone().unwrap_or_else(|| {
            format!(
                "{}-{}",
                year_month(services.clock.now_unix()),
                random_suffix()
            )
        });
        if !valid_kid(&kid) {
            console.error("--kid must be 1-100 characters of A-Z a-z 0-9 . _ : -");
            return Ok(1);
        }

        let dir = Path::new(&self.path);
        let private_path = dir.join(format!("jwt-private-{kid}.key"));
        let public_path = dir.join(format!("jwt-public-{kid}.key"));
        if private_path.exists() || public_path.exists() {
            console.error("Key files already exist for this key id; choose another --kid.");
            return Ok(1);
        }
        let Ok(pair) = generate_pair(algorithm) else {
            console.error("Unable to generate the key pair.");
            return Ok(1);
        };
        let written = std::fs::create_dir_all(dir).is_ok()
            && write_new(&private_path, pair.private_pem.expose(), 0o600).is_ok();
        if !written {
            console.error("Unable to write the key files.");
            return Ok(1);
        }
        // `write_new` only succeeds for a file this run created, so removing it is safe.
        if write_new(&public_path, &pair.public_pem, 0o644).is_err() {
            let _ = std::fs::remove_file(&private_path);
            console.error("Unable to write the key files.");
            return Ok(1);
        }

        console.info(format!("Generated key pair for kid [{kid}]."));
        console.line(format!("  Private: {}", private_path.display()));
        console.line(format!("  Public:  {}", public_path.display()));
        console.line("");
        console.line(format!("SP_JWT_ACTIVE_KID={kid}"));
        console.line(format!(
            "SP_JWT_PRIVATE_KEY_PATH={}",
            private_path.display()
        ));
        console.line(format!("SP_JWT_PUBLIC_KEY_PATH={}", public_path.display()));
        console.line(format!("SP_JWT_ALGORITHM={}", algorithm.as_str()));

        if self.rotate {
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
        Ok(0)
    }
}
