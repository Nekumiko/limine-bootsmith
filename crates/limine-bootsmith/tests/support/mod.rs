use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

pub fn binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let output = Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "build",
                "--locked",
                "--offline",
                "--example",
                "fixture-cli",
                "--message-format=json",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find_map(|msg| msg["executable"].as_str().map(PathBuf::from))
            .expect("fixture CLI executable")
    })
}

pub fn command() -> Command {
    let mut command = Command::new(binary());
    command
        .env("BOOTSMITH_CLI_FIXTURE", "1")
        .env_remove("LIMINE_BOOTSMITH_OUTPUT_DIR");
    command
}
