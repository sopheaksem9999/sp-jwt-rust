//! The one safe file writer of the console commands (key files, `.env`, agent files).
//!
//! Rules: every destination is resolved under a project root, a `..` or an absolute path
//! outside the root is refused, a symlink anywhere on the way (parent directory or the file
//! itself) is refused, new files get their mode from `open(2)` (never chmodded afterwards, so
//! there is no window where a private key is world-readable), and a forced replacement writes
//! a `0600` temp file next to the destination and renames it over it (atomic: a reader sees
//! the old or the new file, never a torn one).
//!
//! Known limit (accepted): the checks are made path by path, not with `openat` file descriptors, so a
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

/// A destination checked and ready: its parent exists, nothing on the way is a symlink and the
/// destination is absent or a regular file (and `force` was given when it exists).
struct Prepared {
    parent: PathBuf,
    name: std::ffi::OsString,
    dest: PathBuf,
    exists: bool,
}

fn prepare(root: &Path, rel: &Path, force: bool) -> Result<Prepared, FsError> {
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
    Ok(Prepared {
        parent,
        name,
        dest,
        exists,
    })
}

/// Creates `dest` (it did not exist when checked) with `O_CREAT|O_EXCL`; another process
/// creating it in between is `Exists`. A failed write removes the file this call created.
fn write_created(dest: &Path, bytes: &[u8], mode: u32) -> Result<(), FsError> {
    let mut file = create_new(dest, mode).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            FsError::Exists
        } else {
            FsError::Io
        }
    })?;
    if file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = std::fs::remove_file(dest);
        return Err(FsError::Io);
    }
    Ok(())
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
    let target = prepare(root, rel, force)?;
    if target.exists {
        replace_atomically(&target.parent, &target.name, &target.dest, bytes, mode)?;
    } else {
        write_created(&target.dest, bytes, mode)?;
    }
    Ok(target.dest)
}

/// One member of a pair written together by [`write_secret_pair`].
pub struct PairFile<'a> {
    pub rel: &'a Path,
    pub bytes: &'a [u8],
    pub mode: u32,
}

/// Writes two files (a key pair) so that a failure never leaves a mismatched pair or loses the
/// old files. Both destinations are checked (symlink, escape, directory, existing without
/// `force`) before anything is written. Without `force` both are created `O_EXCL` and the first
/// is removed again if the second fails. With `force` both replacements are staged as `0600`
/// temp files first; then the first is renamed into place, then the second, and if the second
/// rename fails the first file's previous bytes are restored.
pub fn write_secret_pair(
    root: &Path,
    first: &PairFile<'_>,
    second: &PairFile<'_>,
    force: bool,
) -> Result<(PathBuf, PathBuf), FsError> {
    write_secret_pair_with(root, first, second, force, &|from, to| {
        std::fs::rename(from, to)
    })
}

fn temp_path(target: &Prepared) -> PathBuf {
    target.parent.join(format!(
        ".{}.{}.tmp",
        target.name.to_string_lossy(),
        random_suffix()
    ))
}

fn stage(path: &Path, file: &PairFile<'_>) -> Result<(), FsError> {
    let mut handle = create_new(path, file.mode).map_err(io)?;
    let written = handle
        .write_all(file.bytes)
        .and_then(|()| handle.sync_all());
    drop(handle);
    if written.is_err() {
        let _ = std::fs::remove_file(path);
        return Err(FsError::Io);
    }
    Ok(())
}

pub(crate) fn write_secret_pair_with(
    root: &Path,
    first: &PairFile<'_>,
    second: &PairFile<'_>,
    force: bool,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(PathBuf, PathBuf), FsError> {
    let a = prepare(root, first.rel, force)?;
    let b = prepare(root, second.rel, force)?;
    if a.dest == b.dest {
        return Err(FsError::Invalid);
    }
    if !force {
        write_created(&a.dest, first.bytes, first.mode)?;
        if let Err(error) = write_created(&b.dest, second.bytes, second.mode) {
            // Created by this call (create-only), so removing it is safe.
            let _ = std::fs::remove_file(&a.dest);
            return Err(error);
        }
        return Ok((a.dest, b.dest));
    }
    // What the first file held, to put back if the second rename fails.
    let previous = if a.exists {
        let bytes = std::fs::read(&a.dest).map_err(io)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&a.dest).map_err(io)?.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = first.mode;
        Some((bytes, mode))
    } else {
        None
    };
    let (temp_a, temp_b) = (temp_path(&a), temp_path(&b));
    stage(&temp_a, first)?;
    if let Err(error) = stage(&temp_b, second) {
        let _ = std::fs::remove_file(&temp_a);
        return Err(error);
    }
    if rename(&temp_a, &a.dest).is_err() {
        let _ = std::fs::remove_file(&temp_a);
        let _ = std::fs::remove_file(&temp_b);
        return Err(FsError::Io);
    }
    if rename(&temp_b, &b.dest).is_err() {
        let _ = std::fs::remove_file(&temp_b);
        match previous {
            Some((bytes, mode)) => {
                let _ = replace_atomically(&a.parent, &a.name, &a.dest, &bytes, mode);
            }
            None => {
                let _ = std::fs::remove_file(&a.dest);
            }
        }
        return Err(FsError::Io);
    }
    Ok((a.dest, b.dest))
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn create_new_never_opens_an_existing_file_or_a_symlink() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, "old").unwrap();
        let e = create_new(&p, 0o600).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old");
        let link = d.path().join("link");
        std::os::unix::fs::symlink(d.path().join("nowhere"), &link).unwrap();
        assert!(create_new(&link, 0o600).is_err());
        assert!(!d.path().join("nowhere").exists());
    }

    #[test]
    fn replace_file_refuses_a_symlink_destination_and_creates_0600_by_default() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        std::fs::write(&target, "t").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(replace_file(&link, b"x", None), Err(FsError::Symlink));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "t");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let plain = d.path().join("plain");
        replace_file(&plain, b"x", None).unwrap();
        assert_eq!(mode_of(&plain), 0o600);
        // an explicit final mode wins
        replace_file(&plain, b"y", Some(0o640)).unwrap();
        assert_eq!(mode_of(&plain), 0o640);
    }

    fn pair<'a>(a: &'a Path, b: &'a Path) -> (PairFile<'a>, PairFile<'a>) {
        (
            PairFile {
                rel: a,
                bytes: b"NEW-PRIVATE",
                mode: 0o600,
            },
            PairFile {
                rel: b,
                bytes: b"NEW-PUBLIC",
                mode: 0o644,
            },
        )
    }

    #[test]
    fn pair_force_restores_the_first_file_when_the_second_rename_fails() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("priv"), "OLD-PRIVATE").unwrap();
        std::fs::set_permissions(root.join("priv"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::write(root.join("pub"), "OLD-PUBLIC").unwrap();
        let (p, q) = (Path::new("priv"), Path::new("pub"));
        let (a, b) = pair(p, q);
        let calls = std::cell::Cell::new(0);
        let result = write_secret_pair_with(root, &a, &b, true, &|from, to| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                Err(std::io::Error::other("injected"))
            } else {
                std::fs::rename(from, to)
            }
        });
        assert_eq!(result, Err(FsError::Io));
        assert_eq!(
            std::fs::read_to_string(root.join("priv")).unwrap(),
            "OLD-PRIVATE"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pub")).unwrap(),
            "OLD-PUBLIC"
        );
        assert_eq!(mode_of(&root.join("priv")), 0o600);
        let leftovers: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn pair_force_removes_a_new_first_file_when_the_second_rename_fails() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let (p, q) = (Path::new("priv"), Path::new("pub"));
        let (a, b) = pair(p, q);
        let calls = std::cell::Cell::new(0);
        let result = write_secret_pair_with(root, &a, &b, true, &|from, to| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                Err(std::io::Error::other("injected"))
            } else {
                std::fs::rename(from, to)
            }
        });
        assert_eq!(result, Err(FsError::Io));
        assert!(!root.join("priv").exists() && !root.join("pub").exists());
    }

    #[test]
    fn pair_refuses_before_writing_anything_and_replaces_both_on_success() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("priv"), "OLD-PRIVATE").unwrap();
        let foreign = root.join("foreign");
        std::fs::write(&foreign, "foreign").unwrap();
        std::os::unix::fs::symlink(&foreign, root.join("pub")).unwrap();
        let (p, q) = (Path::new("priv"), Path::new("pub"));
        let (a, b) = pair(p, q);
        assert_eq!(write_secret_pair(root, &a, &b, true), Err(FsError::Symlink));
        assert_eq!(
            std::fs::read_to_string(root.join("priv")).unwrap(),
            "OLD-PRIVATE"
        );
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "foreign");
        // without force an existing first file is refused untouched
        std::fs::remove_file(root.join("pub")).unwrap();
        assert_eq!(write_secret_pair(root, &a, &b, false), Err(FsError::Exists));
        assert!(!root.join("pub").exists());
        // force replaces both with the requested modes
        write_secret_pair(root, &a, &b, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("priv")).unwrap(),
            "NEW-PRIVATE"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pub")).unwrap(),
            "NEW-PUBLIC"
        );
        assert_eq!(mode_of(&root.join("priv")), 0o600);
        assert_eq!(mode_of(&root.join("pub")), 0o644);
        // the same destination twice is refused
        assert_eq!(write_secret_pair(root, &a, &a, true), Err(FsError::Invalid));
    }
}
