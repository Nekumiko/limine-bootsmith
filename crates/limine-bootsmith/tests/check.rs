use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::{ffi::OsStringExt, fs::symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const EFI: &str = "UEFI/x86-64/x86-64";
const BIOS: &str = "BIOS/x86-64/ia-32";
const SOURCE_LIMIT: usize = 1024 * 1024;
const CLEAN: &str =
    "/Linux\nprotocol: linux\npath: boot():/absent-vmlinuz\nmodule_path: boot():/absent-initrd\n";

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"));
    command.args(["config", "check"]);
    command
}

fn menu_check() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"));
    c.args(["menu", "check"]);
    c
}
fn envelope(output: &Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(data["schema_version"], 1);
    data
}

fn settings(dir: &Path, config: &str, targets: &[&str]) {
    fs::write(
        dir.join("settings.toml"),
        format!("config = {config:?}\ntargets = {targets:?}\n"),
    )
    .unwrap();
}

fn stdin_bytes(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn json_scope_aggregation_and_warning_promotion() {
    let source = b"wallpaper: boot():/bg#abc\n/Linux\nprotocol: linux\npath: boot():/vmlinuz\n";
    let common = [
        "-", "--target", EFI, "--target", BIOS, "--target", EFI, "--json",
    ];
    let ok = envelope(&stdin_bytes(&common, source), 0);
    assert_eq!(ok["status"], "ok");
    let report = &ok["result"];
    assert_eq!(report["source"], "<stdin>");
    assert_eq!(report["mode"], "semantic");
    assert_eq!(report["targets"], serde_json::json!([EFI, BIOS]));
    assert_eq!(
        report["counts"],
        serde_json::json!({"warnings": 1, "errors": 0})
    );
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "invalid_digest");
    assert_eq!(diagnostic["severity"], "warning");
    assert_eq!(
        diagnostic["span"],
        serde_json::json!({"start": 21, "end": 25})
    );
    assert_eq!(diagnostic["targets"], report["targets"]);
    assert_eq!(diagnostic["related"], serde_json::json!([]));

    let mut promoted = common.to_vec();
    promoted.push("--warnings-as-errors");
    let failed = envelope(&stdin_bytes(&promoted, source), 1);
    assert_eq!(failed["status"], "error");
    assert_eq!(failed["error"]["code"], "config_check_failed");
    assert_eq!(failed["error"]["details"], *report);

    let syntax = envelope(
        &stdin_bytes(&["-", "--syntax-only", "--json"], b"/Linux\r\n"),
        0,
    );
    assert_eq!(syntax["result"]["mode"], "syntax_only");
    assert_eq!(syntax["result"]["targets"], serde_json::json!([]));
}

#[test]
fn distinguishes_clap_usage_post_parse_usage_and_bad_utf8() {
    let clap = command()
        .args(["-", "--syntax-only", "--target", EFI, "--json"])
        .output()
        .unwrap();
    assert_eq!(clap.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&clap.stdout).unwrap()["error"]["code"],
        "invalid_usage"
    );
    assert!(String::from_utf8_lossy(&clap.stderr).contains("cannot be used with"));

    let usage = envelope(&command().args(["-", "--json"]).output().unwrap(), 2);
    assert_eq!(usage["error"]["code"], "invalid_usage");
    for flag in ["--target", "--syntax-only"] {
        assert!(usage["error"]["message"].as_str().unwrap().contains(flag));
    }
    for target in ["BIOS/aarch64/aarch64", "nonsense"] {
        let invalid = envelope(
            &command()
                .args(["-", "--target", target, "--json"])
                .output()
                .unwrap(),
            2,
        );
        assert_eq!(invalid["error"]["code"], "invalid_usage");
    }

    let invalid = envelope(
        &stdin_bytes(&["-", "--target", EFI, "--json"], b"#\n\xff"),
        1,
    );
    assert_eq!(invalid["error"]["code"], "config_check_failed");
    let finding = &invalid["error"]["details"]["diagnostics"][0];
    assert_eq!(finding["code"], "invalid_utf8");
    assert_eq!(finding["span"], serde_json::json!({"start": 2, "end": 3}));
}

#[test]
fn omitted_settings_targets_are_usage_errors_and_syntax_only_uses_the_named_file() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("settings.toml");
    fs::write(&file, "config = 'menu.conf'\n").unwrap();
    fs::write(temp.path().join("menu.conf"), CLEAN).unwrap();
    let run = || {
        let mut command = menu_check();
        command.arg("--settings").arg(&file).arg("--json");
        command
    };
    let usage = envelope(&run().output().unwrap(), 2);
    assert_eq!(usage["error"]["code"], "invalid_usage");
    let syntax = envelope(&run().arg("--syntax-only").output().unwrap(), 0);
    assert_eq!(syntax["result"]["mode"], "syntax_only");
}

#[test]
fn active_reads_guard_the_active_directory_and_leave_state_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let boot = root.join("boot");
    let aliases = root.join("aliases");
    fs::create_dir(&boot).unwrap();
    fs::create_dir(&aliases).unwrap();
    let active = boot.join("limine.conf");
    fs::create_dir_all(boot.join("EFI/Bootsmith/.state/root")).unwrap();
    let journal = boot.join("EFI/Bootsmith/.state/root/pending.toml");
    fs::write(&active, CLEAN).unwrap();
    fs::write(&journal, "pending fixture").unwrap();
    let copy = boot.join("copy.conf");
    fs::copy(&active, &copy).unwrap();
    symlink(&active, aliases.join("symlink.conf")).unwrap();
    fs::hard_link(&active, aliases.join("hardlink.conf")).unwrap();
    settings(root, "boot/limine.conf", &[EFI, BIOS]);
    let run = || {
        let mut command = menu_check();
        command
            .current_dir(root)
            .args(["--settings", "settings.toml", "--json"]);
        command
    };

    let pending = envelope(&run().output().unwrap(), 1);
    assert_eq!(pending["error"]["code"], "recovery_pending");
    for alias in [
        "boot/limine.conf",
        "./boot/limine.conf",
        "aliases/symlink.conf",
        "aliases/hardlink.conf",
    ] {
        let standalone = envelope(
            &command()
                .current_dir(root)
                .args([alias, "--target", EFI, "--json"])
                .output()
                .unwrap(),
            0,
        );
        assert_eq!(standalone["result"]["targets"], serde_json::json!([EFI]));
    }
    let missing = envelope(
        &command()
            .current_dir(root)
            .args(["boot/copy.conf", "--json"])
            .output()
            .unwrap(),
        2,
    );
    assert_eq!(missing["error"]["code"], "invalid_usage");
    let copied = envelope(
        &command()
            .current_dir(root)
            .args(["boot/copy.conf", "--target", BIOS, "--json"])
            .output()
            .unwrap(),
        0,
    );
    assert_eq!(copied["result"]["targets"], serde_json::json!([BIOS]));
    assert_eq!(fs::read_to_string(&journal).unwrap(), "pending fixture");
    assert_eq!(fs::read_to_string(&active).unwrap(), CLEAN);
    assert_eq!(fs::read_to_string(&copy).unwrap(), CLEAN);
    assert_eq!(fs::read_dir(&boot).unwrap().count(), 3);

    fs::remove_file(journal).unwrap();
    let active_report = envelope(&run().output().unwrap(), 0);
    assert_eq!(
        active_report["result"]["targets"],
        serde_json::json!([EFI, BIOS])
    );
    assert_eq!(fs::read_to_string(active).unwrap(), CLEAN);
    assert_eq!(
        fs::read_dir(boot.join("EFI/Bootsmith/.state/root"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(fs::read_dir(boot).unwrap().count(), 3);
}

#[test]
fn selected_targets_override_settings_but_explicit_settings_errors_are_fatal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("limine.conf"), CLEAN).unwrap();
    settings(dir, "limine.conf", &["BIOS/aarch64/aarch64"]);
    let run = || {
        let mut command = menu_check();
        command
            .current_dir(dir)
            .args(["--settings", "settings.toml", "--json"]);
        command
    };
    let invalid = envelope(&run().output().unwrap(), 2);
    assert_eq!(invalid["error"]["code"], "invalid_usage");
    let overriding = envelope(
        &run()
            .args(["--target", "UEFI/x86-64/ia-32"])
            .output()
            .unwrap(),
        0,
    );
    assert_eq!(
        overriding["result"]["targets"],
        serde_json::json!(["UEFI/x86-64/ia-32"])
    );
    assert_eq!(
        envelope(&run().arg("--syntax-only").output().unwrap(), 0)["result"]["mode"],
        "syntax_only"
    );

    for invalid_settings in ["broken toml", "targets = [42]"] {
        fs::write(dir.join("settings.toml"), invalid_settings).unwrap();
        let failed = envelope(&run().arg("--syntax-only").output().unwrap(), 1);
        assert_eq!(failed["error"]["code"], "operation_failed");
        let offline = envelope(
            &command()
                .current_dir(dir)
                .args(["limine.conf", "--syntax-only", "--json"])
                .output()
                .unwrap(),
            0,
        );
        assert_eq!(offline["status"], "ok");
    }
    let missing = envelope(
        &menu_check()
            .current_dir(dir)
            .args(["--settings", "missing.toml", "--syntax-only", "--json"])
            .output()
            .unwrap(),
        1,
    );
    assert_eq!(missing["error"]["code"], "operation_failed");
}

#[test]
fn limits_regular_files_and_stdin_before_utf8_validation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("limine.conf");
    let mut bytes = vec![b'#'; SOURCE_LIMIT];
    fs::write(&path, &bytes).unwrap();
    let file = || {
        command()
            .arg(&path)
            .args(["--syntax-only", "--json"])
            .output()
            .unwrap()
    };
    envelope(&file(), 0);
    let args = ["-", "--syntax-only", "--json"];
    envelope(&stdin_bytes(&args, &bytes), 0);

    bytes[0] = 0xff;
    bytes.push(b'x');
    fs::write(&path, &bytes).unwrap();
    for output in [file(), stdin_bytes(&args, &bytes)] {
        let failed = envelope(&output, 1);
        assert_eq!(failed["error"]["code"], "operation_failed");
        assert!(
            failed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("1048576-byte limit")
        );
    }

    let mut child = command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&bytes).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("check waited for EOF after reading the byte beyond the limit");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(input);
    let failed = envelope(&child.wait_with_output().unwrap(), 1);
    assert_eq!(failed["error"]["code"], "operation_failed");
}

#[test]
fn renders_human_diagnostics_for_non_utf8_file_names() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp
        .path()
        .join(OsString::from_vec(b"limine-\xff.conf".to_vec()));
    fs::write(&path, "//Orphan\n").unwrap();
    let run = || {
        let mut command = command();
        command
            .arg(&path)
            .args(["--syntax-only", "--color", "never"]);
        command
    };
    let human = run().output().unwrap();
    assert_eq!(human.status.code(), Some(1));
    let stderr = String::from_utf8(human.stderr).unwrap();
    assert!(
        stderr.contains("limine-�.conf")
            && stderr.contains("//Orphan")
            && stderr.contains("orphan_entry"),
        "{stderr}"
    );
    assert!(!stderr.contains('\x1b'));
    assert!(
        String::from_utf8(human.stdout)
            .unwrap()
            .contains("syntax only")
    );
    let json = envelope(&run().arg("--json").output().unwrap(), 1);
    assert_eq!(json["error"]["code"], "path_encoding");
}

#[test]
fn snapshot_read_errors_are_operational_failures() {
    let temp = tempfile::tempdir().unwrap();
    for path in [temp.path().join("absent"), temp.path().to_path_buf()] {
        let result = envelope(
            &command()
                .arg(path)
                .args(["--syntax-only", "--json"])
                .output()
                .unwrap(),
            1,
        );
        assert_eq!(result["error"]["code"], "operation_failed");
    }
}

#[test]
fn standard_layout_without_build_tools_reads_only_the_effective_menu_check() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let dir = root.join("efi/LIMINE");
    fs::create_dir_all(&dir).unwrap();
    let menu = dir.join("Limine.CONF");
    fs::write(&menu, CLEAN).unwrap();
    fs::write(root.join("limine.conf"), b"\xff").unwrap();
    let mut image = vec![0; 320];
    image[..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&64u32.to_le_bytes());
    image[64..68].copy_from_slice(b"PE\0\0");
    image[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    image[84..86].copy_from_slice(&240u16.to_le_bytes());
    image[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    image[156..158].copy_from_slice(&10u16.to_le_bytes());
    image.extend(format!("++CONFIG_B2SUM_SIGNATURE++{}", "0".repeat(128)).bytes());
    fs::write(dir.join("LIMINE_X64.EFI"), image).unwrap();
    let settings = root.join("settings.toml");
    fs::write(&settings, "").unwrap();
    let run = || {
        menu_check()
            .env("PATH", "")
            .arg("--boot-root")
            .arg(root)
            .arg("--settings")
            .arg(&settings)
            .arg("--json")
            .output()
            .unwrap()
    };
    let report = envelope(&run(), 0);
    assert_eq!(report["result"]["source"], menu.to_str().unwrap());
    assert_eq!(report["result"]["targets"], serde_json::json!([EFI]));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    fs::write(dir.join("limine.conf"), CLEAN).unwrap();
    assert!(
        envelope(&run(), 1)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ambiguous")
    );
}
