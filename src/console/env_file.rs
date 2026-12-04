//! A minimal `.env` helper: append a `KEY=value` line when the key is absent. It never
//! overwrites an existing value, never reads a value into output, preserves the file mode and
//! every other line, and replaces the file atomically. A missing file is created `0600`.
//!
//! Known limits: a concurrent writer of the same file can lose its update (read, modify,
//! rename); ownership and extended attributes are not preserved by the rename.

use std::path::Path;

use super::fs::{FsError, create_new, replace_file};

use crate::secret::Secret;
use std::fs::File;

/// Largest `.env` file this helper will read.
const MAX_ENV_BYTES: u64 = 1024 * 1024;

pub struct EnvFile;

fn valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && key.len() <= 128
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A value this helper writes verbatim: visible ASCII only, no whitespace, quote, `#` or `=`
/// ambiguity that would need escaping.
fn valid_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'#' | b'\\' | b'$'))
}

enum Read {
    Missing,
    Text(String, Option<u32>),
}

fn read(path: &Path) -> Result<Read, FsError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(FsError::Symlink),
        Ok(meta) if !meta.is_file() || meta.len() > MAX_ENV_BYTES => Err(FsError::Invalid),
        Ok(meta) => {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                Some(meta.permissions().mode() & 0o7777)
            };
            #[cfg(not(unix))]
            let mode = None;
            let bytes = std::fs::read(path).map_err(|_| FsError::Io)?;
            let text = String::from_utf8(bytes).map_err(|_| FsError::Invalid)?;
            Ok(Read::Text(text, mode))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Read::Missing),
        Err(_) => Err(FsError::Io),
    }
}

fn defines(text: &str, key: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        if line.starts_with('#') {
            return false;
        }
        // `export` followed by any whitespace (a tab too) is the shell form of an assignment.
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
            _ => line,
        };
        line.split_once('=')
            .is_some_and(|(name, _)| name.trim() == key)
    })
}

/// Creates the missing `path` (`0600`) atomically: the content is staged in a temp file next to
/// it and hard-linked into place, so the destination either does not exist or is complete (a
/// failed write leaves nothing behind) and a file created by someone else in the meantime is
/// never replaced (`Exists`).
fn create_missing(
    path: &Path,
    bytes: &[u8],
    write: &dyn Fn(&mut File, &[u8]) -> std::io::Result<()>,
) -> Result<(), FsError> {
    let parent = path.parent().ok_or(FsError::Invalid)?;
    let name = path.file_name().ok_or(FsError::Invalid)?;
    let temp = parent.join(format!(".{}.{}.tmp", name.to_string_lossy(), temp_suffix()));
    let mut file = create_new(&temp, 0o600).map_err(|_| FsError::Io)?;
    let staged = write(&mut file, bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = match staged {
        Ok(()) => std::fs::hard_link(&temp, path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                FsError::Exists
            } else {
                FsError::Io
            }
        }),
        Err(_) => Err(FsError::Io),
    };
    let _ = std::fs::remove_file(&temp);
    result
}

fn temp_suffix() -> String {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    (0..12)
        .map(|_| char::from(b'a' + rng.gen_range(0..26u8)))
        .collect()
}

impl EnvFile {
    /// Whether the file assigns `key` (an empty value counts; a comment or a longer name with
    /// the same prefix does not). A missing file has no key.
    pub fn has_key(path: &Path, key: &str) -> Result<bool, FsError> {
        match read(path)? {
            Read::Missing => Ok(false),
            Read::Text(text, _) => Ok(defines(&text, key)),
        }
    }

    /// Appends `key=value` unless `key` is already assigned; `Ok(true)` when it wrote.
    pub fn put_if_absent(path: &Path, key: &str, value: &Secret) -> Result<bool, FsError> {
        if !valid_key(key) || !valid_value(value.expose()) {
            return Err(FsError::Invalid);
        }
        match read(path)? {
            Read::Missing => {
                let line = format!("{key}={}\n", value.expose());
                create_missing(path, line.as_bytes(), &|file, bytes| {
                    std::io::Write::write_all(file, bytes)
                })?;
                Ok(true)
            }
            Read::Text(text, mode) => {
                if defines(&text, key) {
                    return Ok(false);
                }
                let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
                let mut next = text;
                if !next.is_empty() && !next.ends_with('\n') {
                    next.push_str(newline);
                }
                next.push_str(&format!("{key}={}{newline}", value.expose()));
                replace_file(path, next.as_bytes(), mode)?;
                Ok(true)
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_failed_write_leaves_no_partial_env_file_and_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        let result = create_missing(&env, b"SP_JWT_A=1\n", &|file, bytes| {
            // half of the content reaches the temp file, then the disk "fills up"
            std::io::Write::write_all(file, &bytes[..4])?;
            Err(std::io::Error::other("injected"))
        });
        assert_eq!(result, Err(FsError::Io));
        assert!(names(dir.path()).is_empty(), "{:?}", names(dir.path()));
    }

    #[test]
    fn creation_is_complete_0600_and_never_replaces_a_file_created_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        create_missing(&env, b"SP_JWT_A=1\n", &|f, b| {
            std::io::Write::write_all(f, b)
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "SP_JWT_A=1\n");
        assert_eq!(
            std::fs::metadata(&env).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(names(dir.path()), [".env"]);
        // the destination appeared in between: refused, theirs is untouched, no temp left
        let result = create_missing(&env, b"SP_JWT_B=2\n", &|f, b| {
            std::io::Write::write_all(f, b)
        });
        assert_eq!(result, Err(FsError::Exists));
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "SP_JWT_A=1\n");
        assert_eq!(names(dir.path()), [".env"]);
    }
}
