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

    let script = format!(
        "echo ok > {inside}; cat {secret} > {leak} 2>/dev/null; \
         stat -c %s {secret} > {meta}; ls -l {secret} > {listing}; exit 0",
        inside = sh_quote(&inside),
        secret = sh_quote(&fixture.path(".env")),
        leak = sh_quote(&leak),
        meta = sh_quote(&meta),
        listing = sh_quote(&listing),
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
