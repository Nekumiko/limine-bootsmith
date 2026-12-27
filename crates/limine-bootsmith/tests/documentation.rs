use std::fs;

use limine_bootsmith_system::application::settings::Settings;

#[test]
fn documented_settings_load_with_the_application_parser() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    for guide in [
        include_str!("../../../README.md"),
        include_str!("../../../docs/settings.md"),
        include_str!("../../../docs/menu.md"),
        include_str!("../../../docs/configuration.md"),
    ] {
        for block in guide.split("```toml\n").skip(1) {
            let (example, _) = block.split_once("\n```").unwrap();
            fs::write(&path, example).unwrap();
            Settings::load(Some(&path)).unwrap_or_else(|error| panic!("{example}\n{error}"));
        }
    }
}

#[test]
fn sample_menu_matches_readme_and_guide() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let guide = include_str!("../../../docs/trying.md");
    let readme = include_str!("../../../README.md");
    let (invocation, rest) = guide.split_once(" <<'MENU'\n").unwrap();
    let command = invocation
        .lines()
        .last()
        .unwrap()
        .strip_prefix("limine-bootsmith ")
        .unwrap();
    assert_eq!(command, "config check - --target UEFI/x86-64/x86-64");
    let (source, _) = rest.split_once("\nMENU\n").unwrap();
    for (action, page) in [("check", guide), ("list", readme)] {
        let expected = page
            .split_once("```text\n")
            .unwrap()
            .1
            .split_once("```")
            .unwrap()
            .0;
        let mut child = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
            .args(command.replace("check", action).split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{source}").unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
        assert_eq!(String::from_utf8(result.stdout).unwrap(), expected);
    }
}
