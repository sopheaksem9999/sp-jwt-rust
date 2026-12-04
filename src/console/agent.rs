//! `sp-jwt:agent`: installs the agent skill, the rules file and the MCP entry.
//!
//! Skill and rules are written create-only (an existing file is kept unless `--force`) under
//! `<root>/.agents/`, through the safe writer: nothing leaves the project root and a symlinked
//! directory or file is refused. The templates are embedded and contain no environment value.

use std::path::Path;

use laravel::console::{Console, clap};
use laravel::container::Inject;

use super::ProjectRoot;
use super::boost::{DEFAULT_COMMAND, DEFAULT_PRINCIPAL, run_merge, validate_and_report};
use super::fs::{FsError, write_new_secret_file};
use super::validate::BoundServices;
use crate::config::AppEnv;
use crate::provider::SpJwtServices;

pub(crate) const SKILL_TEMPLATE: &str = include_str!("../../resources/agent/SKILL.md");
pub(crate) const RULES_TEMPLATE: &str = include_str!("../../resources/agent/rules.md");
const SKILL_PATH: &str = ".agents/skills/sp-jwt/SKILL.md";
const RULES_PATH: &str = ".agents/rules/sp-jwt.md";

/// Install the agent skill, rules and MCP entry (all three by default).
#[derive(clap::Parser)]
#[command(name = "sp-jwt:agent")]
pub(crate) struct Agent {
    /// Install the skill only.
    #[arg(long)]
    skill: bool,
    /// Install the rules only.
    #[arg(long)]
    rules: bool,
    /// Configure the MCP entry only.
    #[arg(long)]
    mcp: bool,
    /// Install all three (the default).
    #[arg(long)]
    all: bool,
    /// Overwrite existing skill and rules files.
    #[arg(long)]
    force: bool,
}

fn install(console: &mut Console, root: &Path, rel: &str, text: &str, force: bool) -> bool {
    match write_new_secret_file(root, Path::new(rel), text.as_bytes(), 0o644, force) {
        Ok(_) => {
            console.info(format!("Wrote {rel}."));
            true
        }
        Err(FsError::Exists) => {
            console.info(format!(
                "{rel} already exists; kept (use --force to replace)."
            ));
            true
        }
        Err(error) => {
            console.error(format!("{rel}: {error}."));
            false
        }
    }
}

#[laravel::console::command]
impl Agent {
    async fn handle(
        self,
        console: &mut Console,
        root: Inject<ProjectRoot>,
        services: Inject<SpJwtServices>,
        env: Inject<AppEnv>,
        bound: Inject<BoundServices>,
    ) -> laravel::Result<u8> {
        let all = self.all || !(self.skill || self.rules || self.mcp);
        let mut ok = true;
        if all || self.skill {
            ok &= install(console, &root.0, SKILL_PATH, SKILL_TEMPLATE, self.force);
        }
        if all || self.rules {
            ok &= install(console, &root.0, RULES_PATH, RULES_TEMPLATE, self.force);
        }
        if all || self.mcp {
            ok &= run_merge(console, &root, DEFAULT_COMMAND, DEFAULT_PRINCIPAL);
        }
        ok &= validate_and_report(console, &services, &env, &bound);
        Ok(u8::from(!ok))
    }
}
