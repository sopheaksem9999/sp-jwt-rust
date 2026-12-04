//! SPAPI-48 Task 5: the safe file writer and the `.env` helper.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use sp_jwt_rust::Secret;
use sp_jwt_rust::console::env_file::EnvFile;
use sp_jwt_rust::console::fs::{FsError, ensure_dir_0700, write_new_secret_file};

/// `umask` is process-wide: tests that create files hold this lock.
static UMASK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    UMASK.lock().unwrap_or_else(|e| e.into_inner())
}

struct Umask(libc::mode_t);

impl Umask {
    fn set(mask: libc::mode_t) -> Self {
        // SAFETY: umask has no memory-safety preconditions.
        Self(unsafe { libc::umask(mask) })
    }
}

impl Drop for Umask {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { libc::umask(self.0) };
    }
}

fn root() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn new_secret_file_has_mode_0600_from_creation_not_chmodded_after() {
    let _g = lock();
    let dir = root();
    ensure_dir_0700(dir.path(), Path::new("k")).unwrap();
    {
        // With umask 0o277 the mode requested at creation (0600) becomes 0400. A file created
        // with a default mode and chmodded afterwards would end up 0600 instead.
        let _u = Umask::set(0o277);
        let p = write_new_secret_file(
            dir.path(),
            Path::new("k/private.key"),
            b"secret",
            0o600,
            false,
        )
        .unwrap();
        assert_eq!(
            mode(&p),
            0o400,
            "mode must be given to open(2), not applied afterwards"
        );
    }
    {
        let _u = Umask::set(0);
        let p = write_new_secret_file(
            dir.path(),
            Path::new("k/private2.key"),
            b"secret",
            0o600,
            false,
        )
        .unwrap();
        assert_eq!(mode(&p), 0o600);
        let q = write_new_secret_file(dir.path(), Path::new("k/public.key"), b"pub", 0o644, false)
            .unwrap();
        assert_eq!(mode(&q), 0o644);
        assert_eq!(std::fs::read(&p).unwrap(), b"secret");
    }
}

#[test]
fn second_write_without_force_fails_and_leaves_the_file_untouched() {
    let _g = lock();
    let dir = root();
    let rel = Path::new("a.key");
    write_new_secret_file(dir.path(), rel, b"first", 0o600, false).unwrap();
    let err = write_new_secret_file(dir.path(), rel, b"second", 0o600, false).unwrap_err();
    assert_eq!(err, FsError::Exists);
    assert_eq!(std::fs::read(dir.path().join(rel)).unwrap(), b"first");
}

#[test]
fn force_replaces_atomically_and_keeps_0600() {
    let _g = lock();
    let dir = root();
    let rel = Path::new("a.key");
    let dest = write_new_secret_file(dir.path(), rel, b"first", 0o600, false).unwrap();
    let inode = std::fs::metadata(&dest).unwrap().ino();
    // a hard link to the old file must keep the old content: replacement is rename, not truncate
    std::fs::hard_link(&dest, dir.path().join("old-link")).unwrap();
    write_new_secret_file(dir.path(), rel, b"second", 0o600, true).unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"second");
    assert_eq!(
        std::fs::read(dir.path().join("old-link")).unwrap(),
        b"first"
    );
    assert_ne!(std::fs::metadata(&dest).unwrap().ino(), inode);
    assert_eq!(mode(&dest), 0o600);
    // no temp file is left behind
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|n| n == "a.key" || n == "old-link"),
        "{names:?}"
    );
}

#[test]
fn dotdot_absolute_escape_and_symlink_destinations_are_refused() {
    let _g = lock();
    let dir = root();
    let outside = root();
    for rel in ["../x.key", "a/../../x.key", "/etc/x.key"] {
        let err =
            write_new_secret_file(dir.path(), Path::new(rel), b"s", 0o600, false).unwrap_err();
        assert_eq!(err, FsError::Escape, "{rel}");
    }
    assert!(!dir.path().parent().unwrap().join("x.key").exists());

    // symlinked destination file (dangling and live), with and without force
    std::os::unix::fs::symlink(outside.path().join("target"), dir.path().join("link.key")).unwrap();
    for force in [false, true] {
        let err = write_new_secret_file(dir.path(), Path::new("link.key"), b"s", 0o600, force)
            .unwrap_err();
        assert!(matches!(err, FsError::Symlink | FsError::Exists), "{err:?}");
        assert!(
            !outside.path().join("target").exists(),
            "followed a symlink"
        );
    }
    // symlinked parent directory
    std::os::unix::fs::symlink(outside.path(), dir.path().join("linkdir")).unwrap();
    let err = write_new_secret_file(dir.path(), Path::new("linkdir/x.key"), b"s", 0o600, false)
        .unwrap_err();
    assert_eq!(err, FsError::Symlink);
    assert!(!outside.path().join("x.key").exists());
    let err = ensure_dir_0700(dir.path(), Path::new("linkdir/sub")).unwrap_err();
    assert_eq!(err, FsError::Symlink);
    assert!(!outside.path().join("sub").exists());
}

#[test]
fn absolute_path_inside_the_root_is_accepted() {
    let _g = lock();
    let dir = root();
    let root_path = dir.path().canonicalize().unwrap();
    let p =
        write_new_secret_file(&root_path, &root_path.join("in/x.key"), b"s", 0o600, false).unwrap();
    assert_eq!(p, root_path.join("in/x.key"));
}

#[test]
fn dir_is_created_0700() {
    let _g = lock();
    let dir = root();
    let _u = Umask::set(0);
    let made = ensure_dir_0700(dir.path(), Path::new("a/b")).unwrap();
    assert_eq!(mode(&made), 0o700);
    assert_eq!(mode(made.parent().unwrap()), 0o700);
    // an existing directory keeps its mode
    std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755)).unwrap();
    ensure_dir_0700(dir.path(), Path::new("a/b")).unwrap();
    assert_eq!(mode(&made), 0o755);
}

#[test]
fn env_put_if_absent_never_overwrites_creates_0600_and_preserves_existing_mode_and_other_lines() {
    let _g = lock();
    let dir = root();
    let env: PathBuf = dir.path().join(".env");
    let value = Secret::new("abc123");
    // missing file: created 0600
    let _u = Umask::set(0);
    assert!(EnvFile::put_if_absent(&env, "SP_JWT_A", &value).unwrap());
    assert_eq!(mode(&env), 0o600);
    assert_eq!(std::fs::read_to_string(&env).unwrap(), "SP_JWT_A=abc123\n");
    // existing value is never overwritten
    assert!(!EnvFile::put_if_absent(&env, "SP_JWT_A", &Secret::new("other")).unwrap());
    assert_eq!(std::fs::read_to_string(&env).unwrap(), "SP_JWT_A=abc123\n");

    // existing file: mode and other lines preserved, no trailing newline handled
    std::fs::write(&env, "# comment\nAPP_KEY=base64:zzz\nexport X=1").unwrap();
    std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(EnvFile::put_if_absent(&env, "SP_JWT_B", &value).unwrap());
    assert_eq!(
        std::fs::read_to_string(&env).unwrap(),
        "# comment\nAPP_KEY=base64:zzz\nexport X=1\nSP_JWT_B=abc123\n"
    );
    assert_eq!(mode(&env), 0o640);
    // `export KEY=` counts as present
    assert!(!EnvFile::put_if_absent(&env, "X", &value).unwrap());
    // CRLF files stay CRLF
    std::fs::write(&env, "A=1\r\nB=2\r\n").unwrap();
    assert!(EnvFile::put_if_absent(&env, "SP_JWT_C", &value).unwrap());
    assert_eq!(
        std::fs::read_to_string(&env).unwrap(),
        "A=1\r\nB=2\r\nSP_JWT_C=abc123\r\n"
    );
    // no temp files left
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn env_refuses_symlinks_bad_keys_values_and_non_utf8() {
    let _g = lock();
    let dir = root();
    let target = dir.path().join("real");
    std::fs::write(&target, "A=1\n").unwrap();
    let link = dir.path().join(".env");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        EnvFile::put_if_absent(&link, "SP_JWT_X", &Secret::new("v")).unwrap_err(),
        FsError::Symlink
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "A=1\n");
    assert_eq!(EnvFile::has_key(&link, "A").unwrap_err(), FsError::Symlink);

    let env = dir.path().join("plain.env");
    for (k, v) in [
        ("bad key", "v"),
        ("", "v"),
        ("K=V", "v"),
        ("SP_JWT_X", "a\nB=injected"),
        ("SP_JWT_X", "a\rb"),
        ("SP_JWT_X", ""),
        ("SP_JWT_X", "has space"),
    ] {
        assert_eq!(
            EnvFile::put_if_absent(&env, k, &Secret::new(v)).unwrap_err(),
            FsError::Invalid,
            "{k:?}={v:?}"
        );
    }
    assert!(!env.exists());
    std::fs::write(&env, [0xff, 0xfe, b'\n']).unwrap();
    assert_eq!(
        EnvFile::put_if_absent(&env, "SP_JWT_X", &Secret::new("v")).unwrap_err(),
        FsError::Invalid
    );
    assert_eq!(std::fs::read(&env).unwrap(), [0xff, 0xfe, b'\n']);
}

#[test]
fn env_has_key_ignores_commented_and_prefix_matches() {
    let _g = lock();
    let dir = root();
    let env = dir.path().join(".env");
    assert!(
        !EnvFile::has_key(&env, "SP_JWT_X").unwrap(),
        "missing file has no key"
    );
    std::fs::write(
        &env,
        "# SP_JWT_X=1\nSP_JWT_XY=1\n  SP_JWT_Z = 2\nexport SP_JWT_E=1\n",
    )
    .unwrap();
    assert!(!EnvFile::has_key(&env, "SP_JWT_X").unwrap());
    assert!(EnvFile::has_key(&env, "SP_JWT_XY").unwrap());
    assert!(EnvFile::has_key(&env, "SP_JWT_Z").unwrap());
    assert!(EnvFile::has_key(&env, "SP_JWT_E").unwrap());
    // an empty assignment is still present: never overwritten
    std::fs::write(&env, "SP_JWT_X=\n").unwrap();
    assert!(EnvFile::has_key(&env, "SP_JWT_X").unwrap());
}

#[test]
fn env_value_never_appears_in_errors_or_debug() {
    let _g = lock();
    let dir = root();
    let env = dir.path().join(".env");
    let err = EnvFile::put_if_absent(&env, "bad key", &Secret::new("TOPSECRETVALUE")).unwrap_err();
    assert!(!format!("{err} {err:?}").contains("TOPSECRETVALUE"));
}

#[test]
fn export_followed_by_any_whitespace_counts_as_defined_and_is_never_duplicated() {
    let _g = lock();
    let dir = root();
    let env = dir.path().join(".env");
    for (index, prefix) in ["export ", "export\t", "export  \t ", "  export\t"]
        .iter()
        .enumerate()
    {
        let key = format!("SP_JWT_EXP{index}");
        std::fs::write(&env, format!("{prefix}{key}=1\n")).unwrap();
        assert!(EnvFile::has_key(&env, &key).unwrap(), "{prefix:?}");
        assert!(
            !EnvFile::put_if_absent(&env, &key, &Secret::new("2")).unwrap(),
            "{prefix:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&env).unwrap().matches(&key).count(),
            1
        );
    }
    // a key that merely starts with "export" is a different key
    std::fs::write(&env, "exportSP_JWT_Q=1\n").unwrap();
    assert!(!EnvFile::has_key(&env, "SP_JWT_Q").unwrap());
}
