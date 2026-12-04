//! Shared rig of the console command tests: an application whose project root is a fresh
//! temp directory, and a few helpers to look at what a command printed.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use laravel::foundation::{Application, ApplicationBuilder};
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::testing::test_builder;

pub struct Rig {
    pub dir: tempfile::TempDir,
    pub app: Application,
}

impl Rig {
    pub fn new() -> Self {
        Self::with(|b| b)
    }

    pub fn with(configure: impl FnOnce(ApplicationBuilder) -> ApplicationBuilder) -> Self {
        Self::with_provider(SpJwtRustServiceProvider::new(), configure)
    }

    pub fn with_provider(
        provider: SpJwtRustServiceProvider,
        configure: impl FnOnce(ApplicationBuilder) -> ApplicationBuilder,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        let builder =
            test_builder(provider).with_env("APP_BASE_PATH", root.to_string_lossy().into_owned());
        let app = configure(builder).create();
        Self { dir, app }
    }

    /// Like [`Rig::with`], but `setup` can create files under the root before the application
    /// (and its key repository) is built; `configure` also gets the root.
    pub fn build(
        setup: impl FnOnce(&Path),
        configure: impl FnOnce(ApplicationBuilder, &Path) -> ApplicationBuilder,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        setup(&root);
        let builder = test_builder(SpJwtRustServiceProvider::new())
            .with_env("APP_BASE_PATH", root.to_string_lossy().into_owned());
        let app = configure(builder, &root).create();
        Self { dir, app }
    }

    /// An application with no `SP_JWT_*` variable at all (a fresh install), invoked as
    /// `<command>` so `boot()` lets the bootstrap commands run, plus `envs`.
    pub fn fresh(command: &str, envs: &[(&str, &str)]) -> Self {
        use laravel::foundation::Application;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        let command_arg = command.to_owned();
        let mut builder = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(move |providers| {
                providers.add(
                    SpJwtRustServiceProvider::new()
                        .with_invocation(vec!["app".into(), command_arg.clone().into()]),
                );
            })
            .with_env("APP_BASE_PATH", root.to_string_lossy().into_owned());
        for (k, v) in envs {
            builder = builder.with_env(*k, *v);
        }
        Self {
            dir,
            app: builder.create(),
        }
    }

    /// [`Rig::fresh`] with a static subject resolver registered, so only the settings under
    /// test can fail validation.
    pub fn fresh_with_resolver(command: &str, envs: &[(&str, &str)]) -> Self {
        use laravel::foundation::Application;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        let command_arg = command.to_owned();
        let mut builder = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(move |providers| {
                providers.add(
                    SpJwtRustServiceProvider::new()
                        .with_subject_resolver(std::sync::Arc::new(
                            sp_jwt_rust::testing::StaticSubjectResolver::new(),
                        ))
                        .with_invocation(vec!["app".into(), command_arg.clone().into()]),
                );
            })
            .with_env("APP_BASE_PATH", root.to_string_lossy().into_owned());
        for (k, v) in envs {
            builder = builder.with_env(*k, *v);
        }
        Self {
            dir,
            app: builder.create(),
        }
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().expect("canonical tempdir")
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root().join(rel)
    }

    pub fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path(rel)).unwrap_or_default()
    }
}

#[cfg(unix)]
pub fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Every non-delimiter line of a PEM file: text that must never reach a command's output.
pub fn pem_body_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .map(|l| l.trim().to_owned())
        .collect()
}
