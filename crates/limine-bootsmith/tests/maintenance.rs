use limine_bootsmith_core::deployment::hash_bytes;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};
const MACHINE: &str = "1234567890abcdef1234567890abcdef";
const X86: &str = "UEFI/x86-64/x86-64";
const ARM: &str = "UEFI/aarch64/aarch64";

struct Trial(tempfile::TempDir);
impl Trial {
    fn new() -> Self {
        let trial = Self(tempfile::tempdir().unwrap());
        let root = trial.0.path();
        for (version, base) in [("6.1", "linux"), ("6.2", "linux-lts")] {
            let dir = root.join("modules").join(version);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("pkgbase"), base).unwrap();
            fs::write(dir.join("vmlinuz"), version).unwrap();
        }
        let settings = format!(
            "[hook]\nmodules='modules'\ngroup='Trial'\ncmdline='rw'\n\
             generator='booster'\nmachine='{MACHINE}'\n"
        );
        fs::write(root.join("settings.toml"), settings).unwrap();
        for (name, cmd) in [
            (
                "pacman",
                r#"for f in "$PWD"/modules/*/pkgbase; do [ -f "$f" ] || continue; echo "linux $f"; done"#,
            ),
            (
                "booster",
                r#"for destination do :; done; printf initrd > "$destination""#,
            ),
        ] {
            let path = root.join(name);
            fs::write(&path, format!("#!/bin/sh\n{cmd}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir_all(trial.boot()).unwrap();
        trial.write("# test\n");
        trial.ok(&["update"]);
        trial
    }
    fn boot(&self) -> PathBuf {
        self.0.path().join("out/boot")
    }
    fn menu(&self) -> String {
        fs::read_to_string(self.boot().join("limine.conf")).unwrap()
    }
    fn write(&self, menu: &str) {
        fs::write(self.boot().join("limine.conf"), menu).unwrap()
    }
    fn run(&self, args: &[&str]) -> Output {
        let root = self.0.path();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"));
        cmd.current_dir(root)
            .env("PATH", root)
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", root.join("out"))
            .args(args);
        if args[0] != "config" {
            cmd.args(["--settings", "settings.toml"]);
        }
        cmd.output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(out.status.success(), "{args:?} {out:?}");
        out
    }
    fn fail(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?} {out:?}");
        out
    }
    fn lts(&self) -> PathBuf {
        self.boot().join(
            self.menu()
                .split("//linux-lts")
                .nth(1)
                .unwrap()
                .split("path: boot():/")
                .nth(1)
                .unwrap()
                .split('#')
                .next()
                .unwrap(),
        )
    }
    fn remove_lts(&self) -> PathBuf {
        self.ok(&["menu", "default", "Trial/linux-lts"]);
        let root = self.0.path();
        fs::rename(root.join("modules/6.2"), root.join("removed")).unwrap();
        let queue = self.boot().join(format!(
            "EFI/Bootsmith/.state/root/machines/removals-{MACHINE}"
        ));
        fs::create_dir_all(queue.parent().unwrap()).unwrap();
        fs::write(&queue, "linux-lts\n").unwrap();
        queue
    }
}

#[test]
fn managed_checksums_require_inventory_agreement() {
    let t = Trial::new();
    let path = t.lts();
    fs::write(&path, b"bad").unwrap();
    let before = t.menu();
    for args in [
        &["refresh", "--dry-run"][..],
        &["refresh", "Trial/linux-lts"],
        &["checksums", "refresh", "--all"],
    ] {
        let out = t.fail(args);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("linux-lts"),
            "{out:?}"
        );
        assert_eq!(before, t.menu());
    }
    t.ok(&["refresh", "Trial/linux"]);
    t.write(&before.replace(
        &hash_bytes(b"6.2").to_string(),
        &hash_bytes(b"bad").to_string(),
    ));
    t.fail(&["refresh"]);
    t.ok(&["rebuild", "linux-lts"]);
    assert_eq!(fs::read(t.lts()).unwrap(), b"6.2");
    t.ok(&["refresh"]);
}

#[test]
fn unrelated_rebuild_reports_damage_and_publishes_safe_work() {
    let t = Trial::new();
    fs::write(t.lts(), b"bad").unwrap();
    fs::write(t.0.path().join("modules/6.1/vmlinuz"), b"new").unwrap();
    let out = t.fail(&["rebuild", "linux", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["status"], "partial");
    assert!(t.menu().contains(&hash_bytes(b"new").to_string()));
    assert!(!t.menu().contains(&hash_bytes(b"bad").to_string()));
}

#[test]
fn queued_default_is_replaced_and_removal_survives_retry() {
    let t = Trial::new();
    let queue = t.remove_lts();
    let before = t.menu();
    let out = t.ok(&["update", "--dry-run", "--json"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Trial/linux"));
    assert_eq!(before, t.menu());
    assert!(queue.exists());
    t.ok(&["update"]);
    assert!(!queue.exists());
    assert!(!t.menu().contains("linux-lts"));
    assert!(t.menu().contains("default_entry: Trial/linux"));
    let after = t.menu();
    t.ok(&["update"]);
    assert_eq!(after, t.menu());
}

#[test]
fn empty_menu_chooses_kernel_and_manual_removal_explains_selection() {
    let t = Trial::new();
    assert!(t.menu().contains("default_entry: Trial/linux"));
    assert!(t.menu().contains("# test"));
    let out = t.fail(&["menu", "remove", "Trial/linux"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--select-default"));
}

#[test]
fn deployed_verify_is_read_only() {
    let t = Trial::new();
    let before = t.menu();
    fs::write(t.lts(), b"bad").unwrap();
    t.ok(&["menu", "check"]);
    let out = t.fail(&["menu", "check", "--verify", "--json"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("mismatch"));
    fs::remove_file(t.lts()).unwrap();
    let out = t.fail(&["menu", "check", "--verify"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
    assert_eq!(before, t.menu());
}

#[test]
fn shared_edits_explain_scope_and_managed_edits_warn() {
    let t = Trial::new();
    let out = t.ok(&[
        "menu",
        "edit",
        "Trial/linux",
        "--cmdline",
        "quiet",
        "--dry-run",
    ]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("cmdline.append"));
    let path = t.0.path().join("shared");
    fs::write(
        &path,
        "/Shared\nprotocol: linux\npath: boot():/vmlinuz-${ARCH}\n",
    )
    .unwrap();
    let out = t.ok(&[
        "config",
        "edit",
        "shared",
        "Shared",
        "--kernel",
        "boot():/new",
        "--target",
        X86,
        "--target",
        ARM,
    ]);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("aarch64") && text.contains("x86-64"),
        "{out:?}"
    );
}

#[test]
fn no_verified_replacement_keeps_queue_and_manual_children() {
    let t = Trial::new();
    fs::write(t.boot().join("manual"), "rescue").unwrap();
    t.ok(&[
        "menu",
        "add",
        "Local",
        "--parent",
        "Trial",
        "--kernel",
        "boot():/manual",
    ]);
    let queue = t.remove_lts();
    fs::rename(
        t.0.path().join("modules/6.1"),
        t.0.path().join("removed-linux"),
    )
    .unwrap();
    let before = t.menu();
    for args in [&["update", "--dry-run"][..], &["update"], &["update"]] {
        let error = t.fail(args);
        assert!(
            String::from_utf8_lossy(&error.stderr).contains("--select-default"),
            "{error:?}"
        );
        assert_eq!(t.menu(), before);
        assert!(queue.exists());
    }
    t.ok(&["update", "--select-default", "Trial/Local"]);
    assert!(!queue.exists());
    assert!(t.menu().contains("default_entry: Trial/Local"));
    assert!(t.menu().contains("//Local"));
}

#[test]
fn same_base_upgrade_does_not_replace_selected_identity() {
    let t = Trial::new();
    let _queue = t.remove_lts();
    fs::rename(t.0.path().join("removed"), t.0.path().join("modules/6.3")).unwrap();
    t.ok(&["update"]);
    assert!(t.menu().contains("default_entry: Trial/linux-lts"));
    assert!(t.menu().contains("Linux 6.3"));
}

#[test]
fn verification_distinguishes_unchecked_from_broken_references() {
    let t = Trial::new();
    fs::write(t.boot().join("local"), "test").unwrap();
    t.write("/Local\nprotocol: linux\npath: boot():/local\n/Remote\nprotocol: linux\npath: tftp():/remote\n");
    let out = t.ok(&["menu", "check", "--verify", "--json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("missing_checksum") && text.contains("remote_file"),
        "{text}"
    );
    t.fail(&["menu", "check", "--verify", "--warnings-as-errors"]);
    t.write("/Elsewhere\nprotocol: linux\npath: boot(9):/kernel\n");
    let out = t.fail(&["menu", "check", "--verify", "--json"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("unresolved_file"),
        "{out:?}"
    );
}

#[test]
fn shared_selector_conflict_preserves_original_source() {
    let t = Trial::new();
    let path = t.0.path().join("shared");
    let source = "/Shared\nif_arch: x86-64\nprotocol: linux\npath: boot():/one\n/Shared\nif_arch: aarch64\nprotocol: linux\npath: boot():/two\n";
    fs::write(&path, source).unwrap();
    t.fail(&[
        "config",
        "edit",
        "shared",
        "Shared",
        "--kernel",
        "boot():/new",
        "--target",
        X86,
        "--target",
        ARM,
    ]);
    assert_eq!(fs::read_to_string(path).unwrap(), source);
}

#[test]
fn refresh_repairs_stale_text_and_missing_payload_requires_rebuild() {
    let t = Trial::new();
    let path = t.lts();
    let before = t.menu();
    t.write(&before.replace(
        &hash_bytes(b"6.2").to_string(),
        &hash_bytes(b"stale").to_string(),
    ));
    t.ok(&["refresh", "Trial/linux-lts"]);
    assert_eq!(before, t.menu());
    fs::remove_file(&path).unwrap();
    t.fail(&["rebuild", "linux"]);
    assert_eq!(before, t.menu());
    t.ok(&["rebuild", "linux-lts"]);
    assert_eq!(fs::read(t.lts()).unwrap(), b"6.2");
    t.ok(&["menu", "check", "--verify", "--warnings-as-errors"]);
}

#[test]
fn manual_reference_to_managed_file_uses_inventory_even_after_menu_digest_changes() {
    let t = Trial::new();
    let path = t.lts();
    fs::write(&path, "bad").unwrap();
    let relative = path.strip_prefix(t.boot()).unwrap();
    let menu = format!(
        "/Pinned\nprotocol: linux\npath: boot():/{}#{}\n",
        relative.display(),
        hash_bytes(b"bad")
    );
    t.write(&menu);
    let out = t.fail(&["menu", "check", "--verify", "--json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("inventory_mismatch") && !text.contains("checksum_mismatch"));
    t.fail(&["refresh", "Pinned"]);
    assert_eq!(menu, t.menu());
}

#[test]
fn disabled_timeout_does_not_acquire_an_automatic_default() {
    let t = Trial::new();
    t.write("# personal\ntimeout: no\n");
    t.ok(&["update"]);
    assert!(t.menu().contains("timeout: no"));
    assert!(!t.menu().contains("default_entry:"));
}

#[test]
fn failed_ownership_scan_reports_command_and_preserves_queued_default() {
    let t = Trial::new();
    let queue = t.remove_lts();
    let menu = t.menu();
    fs::write(t.0.path().join("pacman"), "#!/bin/sh\nexit 9\n").unwrap();
    let out = t.fail(&["update", "--json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("pacman -Ql") && text.contains("exit status: 9"),
        "{text}"
    );
    assert!(queue.exists());
    assert_eq!(menu, t.menu());
}

#[test]
fn single_target_macro_replacement_warns_in_preview_and_execution() {
    let t = Trial::new();
    let path = t.0.path().join("shared");
    let source = "/Shared\nprotocol: linux\npath: boot():/vmlinuz-${ARCH}\n";
    fs::write(&path, source).unwrap();
    let args = [
        "config",
        "edit",
        "shared",
        "Shared",
        "--kernel",
        "boot():/new",
        "--target",
        X86,
        "--json",
    ];
    for preview in [true, false] {
        let mut invocation = args.to_vec();
        if preview {
            invocation.push("--dry-run")
        }
        let out = t.ok(&invocation);
        let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(value["warnings"].to_string().contains("macro expression"));
        assert_eq!(fs::read_to_string(&path).unwrap() == source, preview);
    }
}

#[test]
fn missing_manifest_input_and_invalid_placement_report_the_cause() {
    let t = Trial::new();
    let before = t.menu();
    let manifest = format!(
        r#"version = 1
owner = "abcdef1234567890abcdef1234567890"
title = "Independent"
[[entries]]
key = {{ id = "kernel", variant = "normal" }}
title = "Manual import"
targets = ["{X86}"]
boot = {{ type = "linux", kernel = {{ path = "producer-file", digest = "{}" }} }}
"#,
        hash_bytes(b"producer")
    );
    fs::write(t.0.path().join("manifest"), manifest).unwrap();
    let out = t.fail(&["deploy", "manifest", "--json"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("producer-file"),
        "{out:?}"
    );
    let out = t.fail(&["menu", "order", "Trial/linux", "--before", "Trial/linux"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("destination"),
        "{out:?}"
    );
    assert_eq!(t.menu(), before);
}

#[test]
fn deployed_verify_skips_efi_chainload_on_bios() {
    let t = Trial::new();
    fs::write(t.boot().join("linux"), "kernel").unwrap();
    t.write("/Linux\nprotocol: linux\npath: boot():/linux\n/Shell\nprotocol: efi\npath: boot():/missing.efi\n");
    t.ok(&["menu", "check", "--verify", "--target", "BIOS/x86-64/ia-32"]);
    t.fail(&["menu", "check", "--verify", "--target", X86]);
}

#[test]
fn retained_entry_cannot_replace_default_with_another_kernels_payload() {
    let t = Trial::new();
    let queue = t.remove_lts();
    let menu = t.menu();
    let kernel_path = |id: &str| {
        menu.lines()
            .find(|line| line.contains(&format!("/kernels/{id}/vmlinuz/")))
            .unwrap()
    };
    let edited = menu.replace(kernel_path("linux"), kernel_path("linux-lts"));
    t.write(&edited);
    // Keep the edited entry in place when the generator fails.
    fs::write(t.0.path().join("booster"), "#!/bin/sh\nexit 1\n").unwrap();
    let out = t.fail(&["update"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--select-default"),
        "{out:?}"
    );
    assert!(queue.exists());
    assert_eq!(t.menu(), edited);
}
