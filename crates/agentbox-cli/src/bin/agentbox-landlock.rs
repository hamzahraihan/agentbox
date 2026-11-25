//! Landlock helper: restrict our own filesystem rights, then `exec` a command.
//!
//! agentbox spawns this binary as the innermost isolation layer of a Run. It
//! applies a Landlock ruleset to itself and only then replaces itself with the
//! sandboxed command, so everything the command does inherits the ruleset.
//!
//! Failures are fatal and loud: an unenforced ruleset is a sandbox that does
//! not exist, so the helper exits 125 instead of running the command
//! unprotected.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use clap::Parser;
use landlock::{
    path_beneath_rules, Access, AccessFs, RestrictionStatus, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI,
};

/// Exit code agentbox reserves for a sandbox setup or policy failure.
const SETUP_ERROR: i32 = 125;

#[derive(Parser, Debug)]
#[command(name = "agentbox-landlock", version, about)]
struct Cli {
    /// Path the sandboxed command may read but not write.
    #[arg(long, value_name = "PATH")]
    ro: Vec<PathBuf>,
    /// Path the sandboxed command may read and write.
    #[arg(long, value_name = "PATH")]
    rw: Vec<PathBuf>,
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() {
    let cli = Cli::parse();
    std::process::exit(run(&cli));
}

/// Apply the ruleset, then replace this process with the requested command.
///
/// The returned value only happens on a failure path; a successful `exec`
/// never returns.
fn run(cli: &Cli) -> i32 {
    let status = match restrict(cli) {
        Ok(status) => status,
        Err(err) => return fail(&format!("landlock setup failed: {err}")),
    };

    if status.ruleset != RulesetStatus::FullyEnforced {
        return fail(&format!(
            "landlock ruleset is not fully enforced ({:?}); refusing to run",
            status.ruleset
        ));
    }

    exec(cli)
}

/// Restrict this process to read-only `--ro` paths and read-write `--rw` paths.
fn restrict(cli: &Cli) -> Result<RestrictionStatus, landlock::RulesetError> {
    let access_all = AccessFs::from_all(ABI::V1);
    let access_read = AccessFs::from_read(ABI::V1);

    Ruleset::default()
        .handle_access(access_all)?
        .create()?
        .add_rules(path_beneath_rules(&cli.ro, access_read))?
        .add_rules(path_beneath_rules(&cli.rw, access_all))?
        .restrict_self()
}

/// Replace this process with the sandboxed command.
fn exec(cli: &Cli) -> i32 {
    let Some((program, args)) = cli.command.split_first() else {
        return fail("no command given to exec");
    };

    let mut command = Command::new(program);
    command.args(args);
    let err = command.exec();
    fail(&format!("failed to exec {program}: {err}"))
}

/// Report a fatal setup error on stderr and yield the setup exit code.
fn fail(message: &str) -> i32 {
    eprintln!("agentbox-landlock: {message}");
    let _ = std::io::stderr().flush();
    SETUP_ERROR
}
