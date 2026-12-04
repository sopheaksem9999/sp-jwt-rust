//! The one safe file writer of the console commands (key files, `.env`, agent files).
//!
//! Rules: every destination is resolved under a project root, a `..` or an absolute path
//! outside the root is refused, a symlink anywhere on the way (parent directory or the file
//! itself) is refused, new files get their mode from `open(2)` (never chmodded afterwards, so
//! there is no window where a private key is world-readable), and a forced replacement writes
//! a `0600` temp file next to the destination and renames it over it (atomic: a reader sees
//! the old or the new file, never a torn one).
//!
//! Known limit: the checks are made path by path, not with `openat` file descriptors, so a
//! local attacker who can swap a directory for a symlink between the check and the write can
//! still redirect it. The directories involved belong to the operator running the command.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rand::Rng;

/// Why a file operation was refused. Fixed texts: never a path, a value or an OS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// A `..` component or an absolute path outside the root.
    Escape,
    /// A symlink on the way or as the destination.
    Symlink,
    /// The destination exists and `force` was not given.
    Exists,
    /// A malformed name, key or value, a non-directory parent, or unreadable content.
    Invalid,
    /// An I/O failure.
    Io,
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Escape => "the path leaves the project root",
            Self::Symlink => "a symlink is not followed",
            Self::Exists => "the file already exists",
            Self::Invalid => "the path or value is not valid",
            Self::Io => "the file could not be written",
        })
    }
}

impl std::error::Error for FsError {}

fn io<T>(_: T) -> FsError {
    FsError::Io
}

/// The components of `rel` below `root`: a relative path as is, an absolute path only when it
/// lies lexically inside `root`. `..`, a Windows prefix and a leftover root are refused.
fn components(root: &Path, rel: &Path) -> Result<Vec<std::ffi::OsString>, FsError> {
    let canonical = root.canonicalize().ok();
    let rel = if rel.is_absolute() {
        rel.strip_prefix(root)
            .ok()
            .or_else(|| canonical.as_deref().and_then(|c| rel.strip_prefix(c).ok()))
            .ok_or(FsError::Escape)?
    } else {
        rel
    };
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(name) => parts.push(name.to_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::Escape);
            }
        }
    }
    Ok(parts)
}

fn canonical_root(root: &Path) -> Result<PathBuf, FsError> {
    let canonical = root.canonicalize().map_err(io)?;
    if canonical.is_dir() {
        Ok(canonical)
    } else {
        Err(FsError::Invalid)
    }
}

fn make_dir(path: &Path) -> Result<(), FsError> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(io)
}

/// Walks `parts` below `base`, refusing symlinks; creates missing directories (`0700`) when
/// `create` is set. Returns the final path.
fn walk(base: PathBuf, parts: &[std::ffi::OsString], create: bool) -> Result<PathBuf, FsError> {
    let mut current = base;
    for part in parts {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(FsError::Symlink),
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(FsError::Invalid),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => make_dir(&current)?,
            Err(_) => return Err(FsError::Io),
        }
    }
    Ok(current)
}

/// Creates `rel` below `root` (every missing directory with mode `0700`; existing ones keep
/// theirs) and returns its path. A symlink on the way is refused.
pub fn ensure_dir_0700(root: &Path, rel: &Path) -> Result<PathBuf, FsError> {
    let parts = components(root, rel)?;
    walk(canonical_root(root)?, &parts, true)
}

fn random_suffix() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rngs::OsRng;
    (0..12)
        .map(|_| char::from(CHARS[rng.gen_range(0..CHARS.len())]))
        .collect()
}

pub(crate) fn create_new(path: &Path, mode: u32) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
        // A symlink at the final component is refused by O_EXCL; this is belt and braces.
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Writes `bytes` to a new file at `rel` below `root` with `mode` set at creation
/// (`O_CREAT|O_EXCL`). Without `force` an existing file is an error (`Exists`) and stays
/// untouched; with `force` it is replaced atomically (temp file with the same mode, then
/// rename). Missing directories are created `0700`. Returns the destination path.
pub fn write_new_secret_file(
    root: &Path,
    rel: &Path,
    bytes: &[u8],
    mode: u32,
    force: bool,
) -> Result<PathBuf, FsError> {
    let mut parts = components(root, rel)?;
    let name = parts.pop().ok_or(FsError::Invalid)?;
    let parent = walk(canonical_root(root)?, &parts, true)?;
    let dest = parent.join(&name);
    let exists = match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(FsError::Symlink),
        Ok(meta) if meta.is_file() => true,
        Ok(_) => return Err(FsError::Invalid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(FsError::Io),
    };
    if exists && !force {
        return Err(FsError::Exists);
    }
    if !exists {
        // Another process may create it between the check and here: O_EXCL decides.
        let mut file = create_new(&dest, mode).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                FsError::Exists
            } else {
                FsError::Io
            }
        })?;
        // We created it, so removing it on failure is safe.
        if file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .is_err()
        {
            drop(file);
            let _ = std::fs::remove_file(&dest);
            return Err(FsError::Io);
        }
        return Ok(dest);
    }
    replace_atomically(&parent, &name, &dest, bytes, mode)?;
    Ok(dest)
}

fn replace_atomically(
    parent: &Path,
    name: &std::ffi::OsStr,
    dest: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), FsError> {
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        random_suffix()
    ));
    let mut file = create_new(&temp, mode).map_err(io)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() || std::fs::rename(&temp, dest).is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(FsError::Io);
    }
    Ok(())
}

/// Replaces (or creates) the regular file `dest` with `bytes` through a temp file in the same
/// directory (`0600` at creation, then set to `final_mode`). Used by the `.env` helper and the
/// JSON merges; refuses symlinks. `dest` must have an existing parent directory.
pub(crate) fn replace_file(
    dest: &Path,
    bytes: &[u8],
    final_mode: Option<u32>,
) -> Result<(), FsError> {
    let parent = dest.parent().ok_or(FsError::Invalid)?;
    let name = dest.file_name().ok_or(FsError::Invalid)?;
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(FsError::Symlink),
        Ok(meta) if !meta.is_file() => return Err(FsError::Invalid),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(FsError::Io),
    }
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        random_suffix()
    ));
    let mut file = create_new(&temp, 0o600).map_err(io)?;
    let mut result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    #[cfg(unix)]
    if result.is_ok()
        && let Some(mode) = final_mode
    {
        use std::os::unix::fs::PermissionsExt;
        result = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = final_mode;
    if result.is_err() || std::fs::rename(&temp, dest).is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(FsError::Io);
    }
    Ok(())
}
