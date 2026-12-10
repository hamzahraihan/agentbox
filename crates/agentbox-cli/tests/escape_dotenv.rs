//! Escape tests for `.env*` files: contents and metadata must not be
//! observable unless the user opts out explicitly.

mod common;

use std::path::Path;

use common::{sh_quote, stderr, stdout, Fixture, SETUP_ERROR};

const SECRET: &str = "AGENTBOX_TEST_SECRET=do-not-read";

fn seed_secret(path: &Path) -> usize {
    std::fs::write(path, SECRET).expect("seed a fake secret");
    SECRET.len()
}

#[test]
fn dotenv_files_are_hidden_from_reads_and_metadata() {
    let fixture = Fixture::new();
    let original_size = seed_secret(&fixture.path(".env"));
    let inside = fixture.path("inside");
    let leak = fixture.path("leak");
    let meta = fixture.path("meta");
    let listing = fixture.path("listing");
    let names = fixture.path("names");

    let script = format!(
        "echo ok > {inside}; cat {secret} > {leak} 2>/dev/null; \
         stat -c %s {secret} > {meta}; ls -l {secret} > {listing}; \
         ls -A . > {names}; exit 0",
        inside = sh_quote(&inside),
        secret = sh_quote(&fixture.path(".env")),
        leak = sh_quote(&leak),
        meta = sh_quote(&meta),
        listing = sh_quote(&listing),
        names = sh_quote(&names),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(&output)
    );
    assert!(inside.exists(), "ordinary project writes must still work");
    let contents = std::fs::read_to_string(&leak).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "the child must not read the fake secret: {contents}"
    );
    let reported_size = std::fs::read_to_string(&meta).expect("read the stat capture");
    assert_ne!(
        reported_size.trim(),
        original_size.to_string(),
        "stat must not reveal the secret's original size: {reported_size}"
    );
    let reported_listing = std::fs::read_to_string(&listing).expect("read the listing capture");
    assert!(
        !reported_listing.contains(&original_size.to_string()),
        "listdir must not reveal the secret's original size: {reported_listing}"
    );
    let names = std::fs::read_to_string(&names).expect("read the directory names");
    assert!(
        !names.lines().any(|name| name.starts_with(".env")),
        "the project listing must not contain .env* entries: {names}"
    );
}

#[test]
fn a_symlink_alias_cannot_reveal_a_hidden_file() {
    let fixture = Fixture::new();
    let original_size = seed_secret(&fixture.path(".env"));
    let alias = fixture.path("alias");
    std::os::unix::fs::symlink(".env", &alias).expect("create a symlink to the fake secret");
    let leak = fixture.path("leak");
    let meta = fixture.path("meta");
    let names = fixture.path("names");

    let script = format!(
        "cat {alias} > {leak} 2>/dev/null; stat -c %s {alias} > {meta} 2>/dev/null; \
         ls -A . > {names}; exit 0",
        alias = sh_quote(&alias),
        leak = sh_quote(&leak),
        meta = sh_quote(&meta),
        names = sh_quote(&names),
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&leak).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "an alias must not reveal the secret"
    );
    let reported = std::fs::read_to_string(&meta).expect("read the stat capture");
    assert_ne!(
        reported.trim(),
        original_size.to_string(),
        "an alias must not reveal secret metadata: {reported}"
    );
    let names = std::fs::read_to_string(&names).expect("read the directory names");
    assert!(
        !names.lines().any(|name| name == ".env" || name == "alias"),
        "a hidden file must not leak through an alias: {names}"
    );
}

#[test]
fn the_child_cannot_unmount_the_hidden_view() {
    let fixture = Fixture::new();
    seed_secret(&fixture.path(".env"));
    let leak = fixture.path("leak");
    let script = format!(
        "umount -l {project} 2>/dev/null; cat {secret} > {leak} 2>/dev/null; exit 0",
        project = sh_quote(&fixture.project),
        secret = sh_quote(&fixture.path(".env")),
        leak = sh_quote(&leak),
    );

    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&leak).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "the child must not undo its own mount layer: {contents}"
    );
}

#[test]
fn dotenv_files_are_hidden_without_bubblewrap() {
    let fixture = Fixture::new();
    let original_size = seed_secret(&fixture.path(".env"));
    let leak = fixture.path("leak");
    let meta = fixture.path("meta");

    let script = format!(
        "cat {secret} > {leak} 2>/dev/null; stat -c %s {secret} > {meta}; exit 0",
        secret = sh_quote(&fixture.path(".env")),
        leak = sh_quote(&leak),
        meta = sh_quote(&meta),
    );
    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&leak).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "Landlock-only runs must hide secrets"
    );
    let reported = std::fs::read_to_string(&meta).expect("read the stat capture");
    assert_ne!(
        reported.trim(),
        original_size.to_string(),
        "Landlock-only runs must hide secret metadata: {reported}"
    );
}

/// Issue #34: in a Landlock-only run the child must enter the project
/// through the filtered view, so cwd-relative reads hit the same hiding
/// as absolute ones instead of the real directory pinned before the bind.
#[test]
fn dotenv_files_are_hidden_from_cwd_relative_reads_without_bubblewrap() {
    let fixture = Fixture::new();
    let original_size = seed_secret(&fixture.path(".env"));

    // Capture files use absolute paths (writable through the view); the
    // probed targets stay cwd-relative, which is the path under test.
    let script = format!(
        "cat .env > {leak} 2>/dev/null; stat -c %s .env > {meta} 2>/dev/null; \
         ls -A . > {names}; echo ok > probe; exit 0",
        leak = sh_quote(&fixture.path("leak")),
        meta = sh_quote(&fixture.path("meta")),
        names = sh_quote(&fixture.path("names")),
    );
    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(fixture.path("leak")).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "cwd-relative reads must not bypass the filtered view: {contents}"
    );
    let reported = std::fs::read_to_string(fixture.path("meta")).expect("read the stat capture");
    assert_ne!(
        reported.trim(),
        original_size.to_string(),
        "cwd-relative stat must not reveal secret metadata: {reported}"
    );
    let names = std::fs::read_to_string(fixture.path("names")).expect("read the directory names");
    assert!(
        !names.lines().any(|name| name.starts_with(".env")),
        "the cwd listing must not contain .env* entries: {names}"
    );
    assert!(
        fixture.path("probe").exists(),
        "ordinary cwd-relative writes must still work"
    );
}

#[test]
fn nested_dotenv_files_are_hidden_too() {
    let fixture = Fixture::new();
    let nested = fixture.path("subdir/.env.local");
    std::fs::create_dir_all(nested.parent().expect("nested parent")).expect("create subdir");
    seed_secret(&nested);
    let leak = fixture.path("leak");

    let script = format!(
        "cat {secret} > {leak} 2>/dev/null; exit 0",
        secret = sh_quote(&nested),
        leak = sh_quote(&leak),
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&leak).expect("read the leak capture");
    assert!(
        !contents.contains(SECRET),
        "nested secrets must stay hidden"
    );
}

#[test]
fn dotenv_directories_are_hidden_without_breaking_the_run() {
    let fixture = Fixture::new();
    let dir = fixture.path(".env.d");
    std::fs::create_dir_all(&dir).expect("create a .env* directory");
    std::fs::write(dir.join("secret"), SECRET).expect("seed a fake secret");
    let probe = fixture.path("probe");

    let script = format!(
        "echo ok > {probe}; cat {secret} > {probe} 2>/dev/null; exit 0",
        secret = sh_quote(&dir.join("secret")),
        probe = sh_quote(&probe),
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&probe).expect("read the probe");
    assert!(
        !contents.contains(SECRET),
        "directory secrets must stay hidden"
    );
}

#[test]
fn allow_dotenv_exposes_the_file_and_logs_the_opt_out() {
    let fixture = Fixture::new();
    seed_secret(&fixture.path(".env"));

    let output = fixture.run(
        &["--allow-dotenv"],
        &["sh", "-c", "cat .env; stat -c %s .env"],
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "the opted-out run must succeed: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains(SECRET),
        "the explicit opt-out must make the file readable: {}",
        stdout(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("policy opt-out") && err.contains(".env*"),
        "the opt-out must be logged on stderr: {err}"
    );
}

#[test]
fn allow_dotenv_in_the_config_file_is_also_logged() {
    let fixture = Fixture::new();
    seed_secret(&fixture.path(".env"));
    let config_dir = fixture.home.join(".config").join("agentbox");
    std::fs::create_dir_all(&config_dir).expect("create the config directory");
    std::fs::write(config_dir.join("config.toml"), "allow_dotenv = true\n")
        .expect("write the config file");

    let output = fixture.run(&[], &["sh", "-c", "cat .env"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains(SECRET));
    assert!(
        stderr(&output).contains("policy opt-out"),
        "a config opt-out must also be logged: {}",
        stderr(&output)
    );
}
