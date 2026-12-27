mod support;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use limine_bootsmith_core::deployment::hash_bytes;

const TARGET: &str = "UEFI/x86-64/x86-64";

fn settings(boot: &Path) -> String {
    format!(
        "boot = {:?}\nconfig = {:?}\ntargets = [{TARGET:?}]\n",
        boot,
        boot.join("limine.conf")
    )
}

#[test]
fn selected_defaults_match_preview_and_replace_displaced_defaults() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("output");
    let config = output.join("boot/limine.conf");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::create_dir(root.join("modules")).unwrap();
    let pacman = root.join("pacman");
    fs::write(&pacman, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&pacman, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("vmlinuz"), b"kernel").unwrap();
    let settings = root.join("settings.toml");
    let base = "[hook]\nmachine = '0123456789abcdef0123456789abcdef'\ngroup = 'Demo Linux'\nmodules = 'modules'\n[entries.alpha]\nkernel = 'vmlinuz'\ntitle = 'Alpha'\n\
                [entries.beta]\nkernel = 'vmlinuz'\ntitle = 'Beta'\n[limine]\ntimeout = 5\n";
    let update = |args: &[&str]| {
        command(root, "update")
            .current_dir(root)
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("PATH", root)
            .args(args)
            .output()
            .unwrap()
    };
    let check_selection = |selected: &str| {
        let preview = update(&["--select-default", selected, "--dry-run", "--json"]);
        assert!(preview.status.success(), "{preview:?}");
        let preview = json(&preview);
        let candidate = preview["result"]["candidate_config"].as_str().unwrap();
        success(update(&["--select-default", selected]));
        let menu = fs::read_to_string(&config).unwrap();
        assert_eq!(candidate, menu);
        assert_eq!(menu.matches("default_entry:").count(), 1, "{menu}");
        assert!(menu.contains(&format!("default_entry: {selected}\n")));
        success(update(&[]));
        assert_eq!(fs::read_to_string(&config).unwrap(), menu);
    };

    fs::write(&settings, base).unwrap();
    success(update(&[]));
    check_selection("Alpha");

    fs::write(&settings, format!("{base}default_entry = 'Beta'\n")).unwrap();
    success(update(&[]));
    fs::write(&settings, base).unwrap();
    check_selection("Beta");
}

#[test]
fn configured_entries_publish_in_order_and_keep_referenced_files_unmanaged() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("output");
    let boot = output.join("boot");
    let config = boot.join("limine.conf");
    fs::create_dir_all(&boot).unwrap();
    fs::create_dir(root.join("modules")).unwrap();
    let pacman = root.join("pacman");
    fs::write(&pacman, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&pacman, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("vmlinuz"), b"managed kernel").unwrap();
    fs::write(root.join("initrd"), b"managed initrd").unwrap();
    fs::write(boot.join("early.img"), b"external initrd").unwrap();
    let base = "[hook]\nmachine = '0123456789abcdef0123456789abcdef'\ngroup = 'Demo Linux'\nmodules = 'modules'\nearly_initrds = ['absent.img']\n[assets]\nrescue = 'vmlinuz'\n";
    let zebra = "[entries.zebra]\ntitle = 'Zebra'\nkernel = 'asset:rescue'\ninitrds = ['boot():/early.img', 'initrd']\n";
    let alpha = "[entries.alpha]\ntitle = 'Alpha'\nkernel = 'asset:rescue'\n";
    let path = root.join("settings.toml");
    fs::write(&path, format!("{base}{zebra}{alpha}")).unwrap();
    let run = |args: &[&str]| {
        command(root, args[0])
            .current_dir(root)
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("PATH", root)
            .args(&args[1..])
            .output()
            .unwrap()
    };

    let preview = success(run(&["update", "--dry-run"]));
    assert!(preview.contains("Preview new menu"));
    assert!(preview.find("Zebra").unwrap() < preview.find("Alpha").unwrap());
    assert!(!config.exists());
    assert!(!boot.join("EFI/Bootsmith/configured").exists());
    success(run(&["update"]));
    assert!(
        !boot
            .join("EFI/Bootsmith/.state/root/before-repair.conf")
            .exists()
    );
    let initial = fs::read_to_string(&config).unwrap();
    assert!(initial.contains("#@bootsmith-settings zebra"));
    assert!(!initial.contains("comment:"));
    assert!(initial.find("/Zebra").unwrap() < initial.find("/Alpha").unwrap());
    assert!(
        initial.find("boot():/early.img").unwrap() < initial.find("configured/initrd/").unwrap()
    );
    assert_eq!(initial.matches("configured/kernel/").count(), 2);
    assert_eq!(
        fs::read_dir(boot.join("EFI/Bootsmith/configured"))
            .unwrap()
            .count(),
        2
    );
    success(run(&["update"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), initial);

    // The second row is Alpha before the TOML tables are moved.
    let with_default = format!("default_entry: 2\n{initial}");
    fs::write(&config, &with_default).unwrap();
    let alpha = alpha.replace("title = 'Alpha'", "title = 'Alpha renamed'");
    fs::write(&path, format!("{base}{alpha}{zebra}")).unwrap();
    let preview = run(&["update", "--dry-run", "--json"]);
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let candidate = json(&preview);
    let candidate = candidate["result"]["candidate_config"].as_str().unwrap();
    assert!(candidate.find("/Alpha renamed").unwrap() < candidate.find("/Zebra").unwrap());
    assert!(candidate.contains("default_entry: Alpha renamed"));
    assert_eq!(fs::read_to_string(&config).unwrap(), with_default);
    success(run(&["update"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), candidate);
    assert!(success(run(&["menu", "list"])).contains("Default  Alpha renamed"));

    let edit = run(&["menu", "edit", "Zebra", "--title", "Renamed"]);
    assert!(!edit.status.success());
    assert!(String::from_utf8_lossy(&edit.stderr).contains("settings.toml"));
    success(run(&["menu", "add", "Manual", "--kernel", "asset:rescue"]));
    fs::write(&path, format!("{base}{alpha}")).unwrap();
    let without_source = root.join("vmlinuz");
    fs::remove_file(&without_source).unwrap();
    let updated = run(&["update"]);
    assert!(String::from_utf8_lossy(&updated.stderr).contains("using the deployed copy"));
    success(updated);
    let menu = fs::read_to_string(&config).unwrap();
    assert!(!menu.contains("/Zebra"));
    assert!(menu.contains("/Alpha renamed"));
    assert!(menu.contains("/Manual"));
    assert_eq!(
        fs::read(boot.join("early.img")).unwrap(),
        b"external initrd"
    );
    let invalid = "this is not a Limine option\n";
    fs::write(&config, invalid).unwrap();
    assert!(!run(&["update", "--dry-run"]).status.success());
    assert!(!run(&["update"]).status.success());
    assert_eq!(fs::read_to_string(&config).unwrap(), invalid);
}

#[test]
fn update_reorders_managed_groups_around_an_intact_settings_section() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("output");
    let boot = output.join("boot");
    let config = boot.join("limine.conf");
    fs::create_dir_all(&boot).unwrap();
    fs::create_dir(root.join("modules")).unwrap();
    fs::write(root.join("pacman"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(root.join("pacman"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("vmlinuz"), b"kernel").unwrap();
    fs::write(
        root.join("settings.toml"),
        concat!(
            "[hook]\nmachine = '0123456789abcdef0123456789abcdef'\ngroup = 'Demo Linux'\nmodules = 'modules'\n[menu]\ngroup_order = ['Second', 'First']\n",
            "[entries.one]\ntitle = 'One'\nkernel = 'vmlinuz'\n",
            "[entries.two]\ntitle = 'Two'\nkernel = 'vmlinuz'\n",
        ),
    )
    .unwrap();
    let first = "/+First\n#@bootsmith group 1234567890abcdef1234567890abcdef\n//First Linux\nprotocol: linux\npath: boot():/first\n";
    let second = "/Second\n#@bootsmith group abcdef1234567890abcdef1234567890\n//Second Linux\nprotocol: linux\npath: boot():/second\n";
    fs::write(
        &config,
        format!(
            "default_entry: 3\n{first}# Begin Bootsmith settings entries\n\
         /One\nprotocol: linux\npath: boot():/old\n#@bootsmith-settings one\n\
         /Two\nprotocol: linux\npath: boot():/old\n#@bootsmith-settings two\n\
         # End Bootsmith settings entries\n{second}"
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        command(root, args[0])
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("PATH", root)
            .args(&args[1..])
            .output()
            .unwrap()
    };

    assert!(success(run(&["menu", "list"])).contains("Default  One"));
    let preview = run(&["update", "--dry-run", "--json"]);
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview = json(&preview);
    let candidate = preview["result"]["candidate_config"].as_str().unwrap();
    let ordered = [
        "/Second\n",
        "# Begin Bootsmith settings entries\n",
        "/One\n",
        "/Two\n",
        "# End Bootsmith settings entries\n",
        "/+First\n",
    ];
    assert!(
        ordered
            .map(|line| candidate.find(line).unwrap())
            .is_sorted(),
        "{candidate}"
    );
    success(run(&["update"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), candidate);
    assert!(success(run(&["menu", "list"])).contains("Default  One"));
    success(run(&["update"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), candidate);
}

fn command(boot: &Path, action: &str) -> Command {
    let path = boot.join("settings.toml");
    if !path.exists() {
        fs::write(
            &path,
            format!(
                "{}\n[hook]\nmachine = '0123456789abcdef0123456789abcdef'\n",
                settings(boot)
            ),
        )
        .unwrap();
    }
    let mut command = support::command();
    command.arg(action).arg("--settings").arg(path);
    command
}

#[test]
fn replaces_a_target_specific_efi_image_with_a_gzip_reference() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    let text = "/Shell\nif_arch: x86-64\nprotocol: efi\npath: boot():/old.efi\n";
    fs::write(&config, text).unwrap();
    fs::write(
        boot.join("settings.toml"),
        format!("boot = {boot:?}\nconfig = {config:?}\ntargets = [\"{TARGET}\", \"UEFI/aarch64/aarch64\"]\nprimary_target = \"{TARGET}\"\n"),
    ).unwrap();
    // A minimal x86-64 EFI application compressed with gzip.
    let stored = hex::decode("1f8b08000000000002fff38d62201b380071802b03434a1baa780110733331500cb848500b00f79bb434c8000000").unwrap();
    fs::write(boot.join("shell.efi.gz"), &stored).unwrap();
    let wrong = format!("$boot():/shell.efi.gz#{}", hash_bytes(b"wrong"));
    let attempt = command(boot, "menu")
        .args(["edit", "Shell", "--file", &wrong])
        .output()
        .unwrap();
    assert!(!attempt.status.success());
    assert!(String::from_utf8_lossy(&attempt.stderr).contains("digest verification"));
    assert_eq!(fs::read_to_string(&config).unwrap(), text);

    let reference = format!("$boot():/shell.efi.gz#{}", hash_bytes(&stored));
    success(
        command(boot, "menu")
            .args(["edit", "Shell", "--file", &reference])
            .output()
            .unwrap(),
    );
    let menu = fs::read_to_string(&config).unwrap();
    assert!(menu.contains(&format!("path: {reference}")));
    assert!(menu.contains("if_arch: x86-64"));
    assert!(!boot.join("EFI/Bootsmith/configured").exists());
}

fn json(output: &Output) -> serde_json::Value {
    assert!(!output.stdout.contains(&0x1b));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}\n{}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(value["schema_version"], 1);
    value
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn local_output_builds_a_menu_and_artifacts_away_from_the_installed_boot() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let host = temp.path().join("installed");
    let modules = host.join("modules/6.1");
    let local = temp.path().join("trial");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join("pkgbase"), "linux\n").unwrap();
    fs::write(modules.join("vmlinuz"), b"kernel").unwrap();
    fs::write(modules.join("modules.builtin"), b"fixture").unwrap();
    fs::write(host.join("limine.conf"), "# installed menu\n").unwrap();
    let installed_initrds = [host.join("early.img"), host.join("from-cmdline.img")];
    for (path, contents) in installed_initrds.iter().zip([b"early", b"extra"]) {
        fs::write(path, contents).unwrap();
    }
    fs::write(
        host.join("settings.toml"),
        format!(
            "{}\n[limine]\nremember_last_entry=true\n\n[esp]\nfilesystem_uuid='1234-ABCD'\n[enrollment]\nbinary='installed.efi'\n[hook]\ngenerator='booster'\ngroup='Trial'\nmodules='modules'\nproducer_store='installed-store'\nmachine='1234567890abcdef1234567890abcdef'\ncmdline='root=UUID=fixture initrd=/from-cmdline.img'\nearly_initrds=['early.img']\nfallback=true\n",
            settings(&host),
        ),
    )
    .unwrap();
    for (name, script) in [
        (
            "pacman",
            "test \"$1\" = -Ql && printf 'linux %s/pkgbase\\n' \"$FIXTURE_MODULES\"",
        ),
        (
            "booster",
            "for destination do :; done\nprintf 'initramfs fixture' > \"$destination\"",
        ),
    ] {
        let script_path = host.join(name);
        fs::write(&script_path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| {
        command(&host, args[0])
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &local)
            .env("PATH", &host)
            .env("FIXTURE_MODULES", &modules)
            .args(&args[1..])
            .output()
            .unwrap()
    };

    let applied = run(&["update", "--json"]);
    let diagnostics = String::from_utf8_lossy(&applied.stderr);
    assert!(applied.status.success(), "{diagnostics}");
    assert!(!diagnostics.contains("warning:"), "{diagnostics}");
    assert_eq!(json(&applied)["result"]["built"], 2);

    let config_path = local.join("boot/limine.conf");
    let mut misplaced = fs::read_to_string(&config_path).unwrap();
    assert!(misplaced.contains("timeout: 5"));
    assert!(
        misplaced.contains(
            "//linux\n    #@bootsmith entry linux/booster\n    comment: Linux 6.1 · Booster\n"
        ),
        "{misplaced}"
    );
    assert!(misplaced.contains("//linux (fallback)\n    #@bootsmith entry linux/booster fallback\n    comment: Linux 6.1 · Booster\n"));
    assert_eq!(misplaced.matches("comment:").count(), 2);
    assert!(misplaced.contains("default_entry: Trial/linux"));
    assert!(
        misplaced.find("# End Bootsmith global options").unwrap()
            < misplaced.find("default_entry:").unwrap()
    );
    for _ in 0..2 {
        let repeated = run(&["update", "--json"]);
        assert!(repeated.status.success(), "{repeated:?}");
        assert_eq!(fs::read_to_string(&config_path).unwrap(), misplaced);
        assert_eq!(json(&repeated)["result"]["changed"], false);
    }
    let settings_path = host.join("settings.toml");
    let original = fs::read_to_string(&settings_path).unwrap();
    let normal = "Trial/linux";
    let fallback = "Trial/linux (fallback)";
    let check_default = |expected: &str| {
        let menu = fs::read_to_string(&config_path).unwrap();
        let selectors: Vec<_> = menu
            .lines()
            .filter_map(|line| line.strip_prefix("default_entry: "))
            .collect();
        assert_eq!(selectors, [expected], "{menu}");
    };
    success(run(&["update", "--select-default", fallback]));
    check_default(fallback);
    for selected in [normal, fallback, normal] {
        fs::write(
            &settings_path,
            original.replace("[limine]", &format!("[limine]\ndefault_entry='{selected}'")),
        )
        .unwrap();
        success(run(&["update"]));
        check_default(selected);
    }
    fs::write(&settings_path, original).unwrap();
    success(run(&["update"]));
    check_default(fallback);
    success(run(&["update", "--clear-default"]));
    assert!(
        !fs::read_to_string(&config_path)
            .unwrap()
            .contains("default_entry:")
    );
    // Exercise preservation of an explicitly removed default during later updates.
    misplaced = misplaced
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("default_entry:"))
        .collect();
    for contents in [b"early", b"extra"] {
        assert!(misplaced.contains(&hash_bytes(contents).to_string()));
    }
    let microcode = b"local standalone microcode";
    fs::write(local.join("boot/intel-ucode.img"), microcode).unwrap();
    fs::write(local.join("boot/amd-ucode.img"), b"other microcode").unwrap();
    let normal = misplaced.find("//linux\n").unwrap();
    let fallback = misplaced.find("//linux (fallback)\n").unwrap();
    misplaced = format!(
        "{}{}{}",
        &misplaced[..normal],
        &misplaced[fallback..],
        &misplaced[normal..fallback]
    )
    .replace("/+Trial\n", "\t/+  Trial \t\n")
    .replace(
        "//linux\n",
        "   //   linux  \n${NOTE}:value\n${KEY}:literal\n",
    )
    .replace("    protocol: linux\n", "\tprotocol:\tlinux  \n");
    misplaced.insert_str(0, "${NOTE}=comment: test\n${KEY}=comment\n");
    let owner = hash_bytes(b"1234567890abcdef1234567890abcdef/discovered-os").to_string();
    misplaced.insert_str(
        misplaced.find("\t/+  Trial").unwrap(),
        &format!(
            "/+Other operating systems\n#@bootsmith group {}\n\
             //Windows Boot Manager\nprotocol: efi_boot_entry\nentry: Windows Boot Manager\n",
            &owner[..32]
        ),
    );
    fs::write(&config_path, misplaced).unwrap();
    assert!(
        success(run(&["menu", "list"])).contains("Default  Other operating systems (implicit)")
    );
    success(run(&["update", "--dry-run"]));

    let update = run(&["update"]);
    let diagnostics = String::from_utf8_lossy(&update.stderr);
    assert!(update.status.success(), "{diagnostics}");
    assert!(
        diagnostics.contains("booster linux 6.1 built"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("booster linux 6.1 (fallback) built"),
        "{diagnostics}"
    );
    assert!(!diagnostics.contains("(normal)"), "{diagnostics}");
    let config = fs::read_to_string(&config_path).unwrap();
    assert!(config.contains("remember_last_entry: yes"));
    assert!(config.contains("boot():/EFI/Bootsmith/kernels/"));
    assert!(config.contains("\n/+Trial\n    #@bootsmith group "));
    assert!(config.find("\n//linux\n").unwrap() < config.find("\n//linux (fallback)\n").unwrap());
    assert_eq!(config.matches("\n    protocol: linux\n").count(), 2);
    assert!(config.contains("\n${NOTE}:value\n    ${KEY}: literal\n"));
    assert!(config.contains("\n//Windows Boot Manager\nprotocol: efi_boot_entry\n"));
    assert!(!config.contains('\t'));
    assert!(config.contains(&hash_bytes(microcode).to_string()));
    assert!(local.join("kernels").is_dir());
    let menu = success(run(&["menu", "list"]));
    assert!(menu.contains("Default  Trial (implicit)"));
    assert!(menu.contains("Trial/linux"));
    assert!(
        menu.find("Trial  [directory]").unwrap()
            < menu.find("Other operating systems  [directory]").unwrap()
    );
    success(run(&["update"]));
    assert_eq!(fs::read_to_string(&config_path).unwrap(), config);
    success(run(&["menu", "check"]));
    let preview = run(&["reset", "--dry-run"]);
    assert!(preview.stderr.is_empty());
    let preview = success(preview);
    assert!(preview.contains("Selection  last booted entry when available"));
    assert!(preview.contains("booster (fallback)"));
    assert!(!preview.contains("(normal)"));
    let preview = run(&["reset", "--dry-run", "--json"]);
    assert!(preview.status.success());
    assert_eq!(
        json(&preview)["result"]["builds"][0]["early_initrds"],
        serde_json::json!(installed_initrds)
    );
    let preview = run(&["update", "--dry-run", "--select-default", "Trial/linux"]);
    assert!(preview.stderr.is_empty());
    assert!(success(preview).contains("Requested default  Trial/linux"));
    assert_eq!(fs::read_to_string(&config_path).unwrap(), config);
    assert_eq!(
        fs::read_to_string(host.join("limine.conf")).unwrap(),
        "# installed menu\n"
    );
    assert!(!host.join("EFI/Bootsmith/.state/lock").exists());
    assert!(!host.join("installed-store").exists());

    let restricted_boot = temp.path().join("restricted-boot");
    fs::create_dir(&restricted_boot).unwrap();
    let settings_path = host.join("settings.toml");
    let source = fs::read_to_string(&settings_path).unwrap();
    fs::write(
        &settings_path,
        source
            .replacen(
                &format!("boot = {host:?}"),
                &format!("boot = {restricted_boot:?}"),
                1,
            )
            .replace(
                "early_initrds=['early.img']",
                "early_initrds=['boot():/early.img']",
            ),
    )
    .unwrap();
    let local_initrds = [
        local.join("boot/early.img"),
        local.join("boot/from-cmdline.img"),
    ];
    let local_contents = [b"local early", b"local extra"];
    for (path, contents) in local_initrds.iter().zip(local_contents) {
        fs::write(path, contents).unwrap();
    }
    fs::set_permissions(&restricted_boot, fs::Permissions::from_mode(0o000)).unwrap();
    let preview = run(&["update", "--dry-run", "--json"]);
    let applied = run(&["update"]);
    fs::set_permissions(&restricted_boot, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    assert_eq!(
        json(&preview)["result"]["builds"][0]["early_initrds"],
        serde_json::json!(local_initrds)
    );
    success(applied);
    let config = fs::read_to_string(&config_path).unwrap();
    for contents in local_contents {
        assert!(config.contains(&hash_bytes(contents).to_string()));
    }

    let rejected = command(&host, "reset")
        .env("LIMINE_BOOTSMITH_OUTPUT_DIR", "")
        .args(["--dry-run"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("must name a local directory"));
}

#[test]
fn confirmed_local_cleanup_keeps_artifacts_used_by_a_second_menu() {
    let temp = tempfile::tempdir().unwrap();
    let installed = temp.path().join("installed");
    let output = temp.path().join("trial");
    let boot = output.join("boot");
    fs::create_dir(&installed).unwrap();
    fs::create_dir_all(boot.join("EFI/Bootsmith/media/wallpaper")).unwrap();
    fs::create_dir_all(boot.join("EFI/Bootsmith/.state/root")).unwrap();
    fs::write(boot.join("limine.conf"), "# Local menu\n").unwrap();
    fs::write(
        installed.join("settings.toml"),
        format!(
            "{}\n[hook]\nmachine = '0123456789abcdef0123456789abcdef'\n[retention]\nadditional_configs = ['../trial/boot/alternate.conf']\n",
            settings(&installed)
        ),
    )
    .unwrap();
    let mut inventory = format!("installation = \"{}\"\n[assets]\n", hash_bytes(b""));
    let files = [b"retained wallpaper", b"obsolete wallpaper"].map(|contents| {
        let digest = hash_bytes(contents).to_string();
        let path = format!("EFI/Bootsmith/media/wallpaper/261215-{}.qoi", &digest[..8]);
        fs::write(boot.join(&path), contents).unwrap();
        inventory.push_str(&format!(
            "{path:?} = {{digest={digest:?},role=\"media/wallpaper\"}}\n"
        ));
        path
    });
    fs::write(
        boot.join("alternate.conf"),
        format!("wallpaper: boot():/{}\n", files[0]),
    )
    .unwrap();

    for flag in ["--complete-inventory", "--all"] {
        fs::write(boot.join(&files[1]), b"obsolete wallpaper").unwrap();
        fs::write(
            boot.join("EFI/Bootsmith/.state/root/inventory.toml"),
            &inventory,
        )
        .unwrap();
        success(
            command(&installed, "cleanup")
                .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
                .args([flag])
                .output()
                .unwrap(),
        );
        assert!(boot.join(&files[0]).exists());
        assert!(!boot.join(&files[1]).exists());
    }
}

#[test]
fn moving_the_first_entry_updates_the_menu_without_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    fs::write(boot.join("limine.conf"), "remember_last_entry: yes\n/One\nprotocol: linux\npath: boot():/one\n/Two\nprotocol: linux\npath: boot():/two\n").unwrap();
    for flags in [&["--dry-run"][..], &[]] {
        let output = command(boot, "menu")
            .args(["order", "Two", "--before", "One", "--json"])
            .args(flags)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            json(&output)["result"]["implicit_default_changed"],
            serde_json::json!([TARGET])
        );
    }
}

#[test]
fn cleanup_summarizes_retained_artifacts_and_checks_confirmed_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    fs::create_dir_all(boot.join("EFI/Bootsmith/media/wallpaper")).unwrap();
    fs::create_dir_all(boot.join("EFI/Bootsmith/.state/root")).unwrap();
    let mut inventory = format!("installation = \"{}\"\n[assets]\n", hash_bytes(b""));
    let mut paths = Vec::new();
    for contents in [b"active wallpaper", b"unused wallpaper"] {
        let digest = hash_bytes(contents).to_string();
        let relative = format!("EFI/Bootsmith/media/wallpaper/261215-{}.qoi", &digest[..8]);
        fs::write(boot.join(&relative), contents).unwrap();
        inventory.push_str(&format!(
            "{relative:?} = {{digest={digest:?},role=\"media/wallpaper\"}}\n"
        ));
        paths.push(relative);
    }
    fs::write(
        boot.join("EFI/Bootsmith/.state/root/inventory.toml"),
        inventory,
    )
    .unwrap();
    fs::write(
        boot.join("limine.conf"),
        format!("wallpaper: boot():/{}\n", paths[0]),
    )
    .unwrap();

    let storage = command(boot, "storage")
        .args(["--details", "--json"])
        .output()
        .unwrap();
    let report = &json(&storage)["result"];
    assert_eq!(report["active"], 16);
    assert_eq!(report["total"], 32);
    assert_eq!(report["unverifiable"], 16);
    assert_eq!(report["files"].as_array().unwrap().len(), 2);
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
    let preview = command(boot, "cleanup")
        .args(["--dry-run", "--details", "--color", "always"])
        .output()
        .unwrap();
    assert!(preview.stderr.is_empty());
    let rendered = success(preview);
    assert!(rendered.contains('\u{1b}'));
    assert!(rendered.contains("No files eligible for cleanup"));
    assert!(rendered.contains("Artifacts used by retained boot menus  1"));
    assert!(rendered.contains("Awaiting inventory confirmation"));
    assert!(!paths.iter().any(|path| rendered.contains(path)));

    let checked = json(
        &command(boot, "cleanup")
            .args(["--dry-run", "--complete-inventory", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        checked["result"]["artifacts"],
        serde_json::json!([boot.join(&paths[1])])
    );
    assert!(paths.iter().all(|path| boot.join(path).exists()));

    success(
        command(boot, "cleanup")
            .args(["--complete-inventory"])
            .output()
            .unwrap(),
    );
    assert!(boot.join(&paths[0]).exists());
    assert!(!boot.join(&paths[1]).exists());
}

#[test]
fn cli_lists_locates_repairs_and_edits_entries() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    let stored = b"\x1f\x8b\x08stored bytes include the compression header";
    fs::write(boot.join("vmlinuz.gz"), stored).unwrap();
    fs::write(
        &config,
        "/Arch\n  protocol: linux\n  path: $boot():/vmlinuz.gz#broken\n  cmdline: quiet\n",
    )
    .unwrap();

    let listed = success(command(boot, "menu").args(["list"]).output().unwrap());
    assert!(listed.contains("Arch  [linux]  Arch"));
    let resolved = success(
        command(boot, "menu")
            .args(["show", "Arch", "--resolve"])
            .output()
            .unwrap(),
    );
    assert!(resolved.contains(boot.join("vmlinuz.gz").to_str().unwrap()));
    success(
        command(boot, "checksums")
            .args(["refresh", "Arch"])
            .output()
            .unwrap(),
    );
    let updated = fs::read_to_string(&config).unwrap();
    assert!(updated.contains(&format!("vmlinuz.gz#{}", hash_bytes(stored))));
    success(
        command(boot, "checksums")
            .args(["clear", "Arch"])
            .output()
            .unwrap(),
    );
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("path: $boot():/vmlinuz.gz\n")
    );

    fs::write(boot.join("new-vmlinuz"), b"replacement kernel").unwrap();
    success(
        command(boot, "menu")
            .args(["edit", "Arch", "--file", "boot():/new-vmlinuz"])
            .output()
            .unwrap(),
    );
    let updated = fs::read_to_string(&config).unwrap();
    assert!(updated.contains("path: boot():/new-vmlinuz\n"));
    assert!(updated.contains("cmdline: quiet\n"));
    let mut shell = [0; 200];
    shell[..2].copy_from_slice(b"MZ");
    shell[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    shell[0x40..0x44].copy_from_slice(b"PE\0\0");
    shell[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    shell[0x54..0x56].copy_from_slice(&112u16.to_le_bytes());
    shell[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
    shell[0x9c] = 10;
    fs::write(boot.join("shell.efi"), shell).unwrap();
    success(
        command(boot, "menu")
            .args(["add", "Shell", "--efi", "boot():/shell.efi"])
            .output()
            .unwrap(),
    );
    success(
        command(boot, "menu")
            .args(["remove", "Shell"])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read_to_string(config).unwrap(), updated);
}

#[test]
fn arch_hook_rejects_an_unmounted_esp_before_creating_a_lock_or_staging_builds() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    let store = boot.join("kernels");
    fs::write(&config, "# Stale file beneath the mountpoint\n").unwrap();
    fs::write(boot.join("settings.toml"), format!(
        "loader = \"BOOTX64.EFI\"\n{}\n[esp]\nfilesystem_uuid = \"1234-ABCD\"\n\n[hook]\nmachine = '0123456789abcdef0123456789abcdef'\ngroup = 'Demo Linux'\ngenerator = \"mkinitcpio\"\nproducer_store = {:?}\n",
        settings(boot), store
    )).unwrap();
    for phase in ["rebuild", "capture-removals"] {
        let output = command(boot, "hook")
            .args([phase, "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("1234-ABCD")
                || String::from_utf8_lossy(&output.stdout).contains("1234-ABCD")
        );
    }
    assert_eq!(
        fs::read_to_string(config).unwrap(),
        "# Stale file beneath the mountpoint\n"
    );
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
    assert!(!store.exists());
}

#[test]
fn settings_types_are_checked_before_discovery_or_writing() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("settings.toml");
    let binary = env!("CARGO_BIN_EXE_limine-bootsmith");
    for (input, field) in [
        (
            "[retention]\nminimum_free_bytes=1\nkeep_previous=1\ncomplete_inventory=1",
            "bool",
        ),
        (
            "[retention]\nminimum_free_bytes=1\nkeep_previous=1\ncomplete_inventory=\"false\"",
            "bool",
        ),
        ("[hook]\njobs=1.5", "jobs"),
        ("[hook]\ngenerator=[]", "nonempty"),
        ("[hook]\ngenerator=['booster', 'booster']", "distinct"),
        (
            "[kernels.linux]\ngenerator=['dracut', 'dracut']",
            "distinct",
        ),
        ("[kernels.linux]\ngenerator='other'", "unknown generator"),
        ("[hook]\ngenerators=['booster']", "generators"),
        ("[hook]\nfallback_kernels=['linux']", "fallback_kernels"),
        ("[hook]\nlegacy_generator='booster'", "legacy_generator"),
        ("[hook]\nadopt_legacy_title=true", "adopt_legacy_title"),
        (
            "[hook]\ncmdline='rw'\n[hook.uki]\ncmdline=true",
            "choose either",
        ),
        ("[hook]\nunknown=true", "unknown"),
        (
            "[kernels.linux.generators.vendor-initrd]\ncmdline=\"quiet\"",
            "unknown generator",
        ),
        (
            "[kernels.linux]\ncmdline=\"quiet\"\ncmdline_append=\"rw\"",
            "cmdline_append",
        ),
        (
            "[limine.files]\nwallpaper='wallpaper.png'",
            "directly in [limine]",
        ),
        (
            "[limine]\nwallpaper='asset:missing'",
            "undefined asset:missing",
        ),
        (
            "[limine]\nwallpaper='booot():/wallpaper.png'",
            "invalid Limine URI",
        ),
    ] {
        fs::write(&file, input).unwrap();
        let output = Command::new(binary)
            .arg("update")
            .arg("--settings")
            .arg(&file)
            .args(["--dry-run", "--generator", "booster"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(field), "{input} produced {error}");
        assert!(!error.contains("SMBIOS"));
    }
    fs::write(
        &file,
        r#"
[menu]
kernel_order = []
[kernels."linux-lts.1+test"]
generator = "booster"
cmdline.append = "quiet"
"#,
    )
    .unwrap();
    success(
        Command::new(binary)
            .args(["config", "check", "-", "--syntax-only"])
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );
    let missing = Command::new(binary)
        .arg("update")
        .arg("--settings")
        .arg(temp.path().join("absent.toml"))
        .args(["--dry-run"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("No such file"));
}

#[test]
fn relative_and_absolute_settings_use_the_same_retention_paths() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().join("host");
    fs::create_dir_all(base.join("esp/host/esp")).unwrap();
    fs::write(base.join("esp/limine.conf"), "# Current config\n").unwrap();
    fs::write(base.join("esp/alternate.conf"), "# Valid alternate\n").unwrap();
    fs::write(base.join("esp/host/esp/alternate.conf"), "///Decoy\n").unwrap();
    let settings = base.join("settings.toml");
    fs::write(
        &settings,
        format!(
            r#"
boot = "esp"
config = "esp/limine.conf"
targets = ["{TARGET}"]

[hook]
machine = "0123456789abcdef0123456789abcdef"

[retention]
keep_previous = 1
complete_inventory = true
additional_configs = ["esp/alternate.conf"]
pinned_backups = ["esp/pinned-pair"]
"#
        ),
    )
    .unwrap();
    let run = |settings: &Path| {
        support::command()
            .current_dir(temp.path())
            .arg("maintenance")
            .arg("--settings")
            .arg(settings)
            .args(["prune", "--dry-run", "--json"])
            .output()
            .unwrap()
    };
    let relative = run(Path::new("host/settings.toml"));
    let absolute = run(&settings);
    assert_eq!(success(relative), success(absolute));
}

#[test]
fn inspection_selectors_colors_usage_and_preview_are_safe() {
    use std::io::Read;
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    let source = "/A\nprotocol: linux\nif_fw_type: bios\npath: boot():/hidden\n/A\nprotocol: linux\npath: boot():/visible\n";
    fs::write(&config, source).unwrap();
    let lock = boot.join("EFI/Bootsmith/.state/lock");
    // A non-regular lock would reject any writer open.
    fs::create_dir_all(&lock).unwrap();
    let result = command(boot, "menu")
        .args(["list", "--json", "--color", "always"])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let data = json(&result);
    assert_eq!(data["result"]["entries"][0]["visibility"], "hidden");
    assert_eq!(
        data["result"]["entries"][0]["selector"],
        serde_json::Value::Null
    );
    assert_eq!(data["result"]["entries"][1]["selector"], "A");
    assert!(
        success(
            command(boot, "menu")
                .args(["list", "--color", "always"])
                .output()
                .unwrap()
        )
        .contains('\x1b')
    );
    assert!(
        !success(
            command(boot, "menu")
                .env("NO_COLOR", "1")
                .args(["list"])
                .output()
                .unwrap()
        )
        .contains('\x1b')
    );
    let result = command(boot, "menu")
        .args(["show", "A", "--resolve", "--json"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(json(&result)["error"]["code"], "unresolved_file");

    fs::create_dir_all(boot.join("EFI/Bootsmith/.state/root")).unwrap();
    let journal = boot.join("EFI/Bootsmith/.state/root/pending.toml");
    let binary = boot.join("BOOTX64.EFI");
    fs::write(&binary, "previous image").unwrap();
    fs::write(&journal, "pending enrollment").unwrap();
    let result = command(boot, "menu")
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(json(&result)["error"]["code"], "recovery_pending");
    assert_eq!(fs::read_to_string(&config).unwrap(), source);
    assert_eq!(fs::read_to_string(&binary).unwrap(), "previous image");
    assert_eq!(fs::read_to_string(&journal).unwrap(), "pending enrollment");

    fs::remove_dir(&lock).unwrap();
    fs::remove_file(journal).unwrap();
    for args in [
        &[
            "menu",
            "edit",
            "A",
            "--title",
            "B",
            "--allow-default-change",
            "--clear-default",
        ][..],
        &["menu", "timeout", "3", "--select-default", "A"],
        &["checksums", "clear"],
        &[
            "menu",
            "show",
            "A",
            "--id",
            "1234567890abcdef1234567890abcdef/linux",
        ],
        &[
            "menu",
            "add",
            "B",
            "--efi",
            "boot():/file",
            "--initrd",
            "boot():/initrd",
        ],
    ] {
        let response = command(boot, args[0])
            .args(&args[1..])
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(
            response.status.code(),
            Some(2),
            "{args:?} {}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response.stdout).unwrap()["error"]["code"],
            "invalid_usage"
        );
    }
    let result = command(boot, "menu")
        .args(["edit", "A", "--title", "B", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(json(&result)["result"]["would_change"], true);
    assert_eq!(fs::read_to_string(&config).unwrap(), source);
    assert!(!lock.exists());

    let help = success(
        Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
            .arg("--help")
            .output()
            .unwrap(),
    );
    assert!(help.contains("menu") && help.contains("maintenance") && !help.contains("hook"));
    let help = success(
        command(boot, "menu")
            .args(["module", "--help"])
            .output()
            .unwrap(),
    );
    assert!(help.contains("--index"));
    let mut process = command(boot, "menu")
        .args(["list"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = process.stdout.take().unwrap();
    let mut byte = [0; 1];
    output.read_exact(&mut byte).unwrap();
    drop(output);
    assert!(process.wait_with_output().unwrap().status.success());
}

#[test]
fn cli_previews_and_replays_an_independent_manifest_by_file_and_stdin() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    fs::write(&config, "# manual text\n").unwrap();
    fs::write(boot.join("vmlinuz"), b"imported kernel").unwrap();
    let manifest = format!(
        r#"
version = 1
owner = "1234567890abcdef1234567890abcdef"
title = "Independent"
[[entries]]
key = {{ id = "kernel", variant = "normal" }}
title = "Manual import"
targets = ["{TARGET}"]
boot = {{ type = "linux", kernel = {{ path = "vmlinuz", digest = "{}" }} }}
"#,
        hash_bytes(b"imported kernel")
    );
    let file = boot.join("kernel.toml");
    fs::write(&file, &manifest).unwrap();
    let preview = command(boot, "deploy")
        .arg(&file)
        .args(["--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    assert_eq!(json(&preview)["result"]["would_change"], true);
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
    assert_eq!(fs::read_to_string(&config).unwrap(), "# manual text\n");
    let mut process = command(boot, "deploy")
        .current_dir(boot)
        .args(["-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(manifest.as_bytes())
        .unwrap();
    let applied = process.wait_with_output().unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(json(&applied)["result"]["changed"], true);
    let active = fs::read(&config).unwrap();
    let second = command(boot, "deploy")
        .arg(file)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(json(&second)["result"]["changed"], false);
    assert_eq!(active, fs::read(&config).unwrap());
    let owner = "1234567890abcdef1234567890abcdef/kernel";
    success(
        command(boot, "menu")
            .args(["edit", "--id", owner, "--title", "Renamed"])
            .output()
            .unwrap(),
    );
    let show = command(boot, "menu")
        .args(["show", "--id", owner, "--json"])
        .output()
        .unwrap();
    assert_eq!(json(&show)["result"]["title"], "Renamed");
}

#[test]
fn listed_paths_round_trip_through_escapes_and_collapsed_directories() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("alternate.conf");
    fs::write(
        &config,
        concat!(
            "/Group/sub\n//Dup#tag\nprotocol: efi\npath: boot():/hidden\n",
            "//Dup#tag\nprotocol: linux\npath: boot():/one\n",
            "//Dup#tag\nprotocol: linux\npath: boot():/two\n",
            "/-Leading option\nprotocol: linux\npath: boot():/three\n",
        ),
    )
    .unwrap();
    let target = "BIOS/x86-64/ia-32";
    let listed = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
        .args(["config", "list"])
        .arg(&config)
        .args(["--target", target, "--json"])
        .output()
        .unwrap();
    let data = json(&listed);
    let entries = data["result"]["entries"].as_array().unwrap();
    assert_eq!(entries[1]["selector"], serde_json::Value::Null);
    for (index, uri) in [(2, "boot():/one"), (3, "boot():/two"), (4, "boot():/three")] {
        let path = entries[index]["selector"].as_str().unwrap();
        let show = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
            .args(["config", "show"])
            .arg(&config)
            .args([path, "--target", target, "--json"])
            .output()
            .unwrap();
        assert_eq!(json(&show)["result"]["files"][0]["uri"], uri);
    }
    assert_eq!(entries[3]["selector"], r"Group\/sub/Dup\#tag#1");
    assert_eq!(entries[4]["selector"], r"\-Leading option");
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
}

#[test]
fn enrollment_preview_annotates_the_candidate_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let config = boot.join("limine.conf");
    fs::write(&config, "# before\n").unwrap();
    let binary = boot.join("BOOTX64.EFI");
    fs::write(
        &binary,
        format!(
            "EFI data++CONFIG_B2SUM_SIGNATURE++{}signed",
            "0".repeat(128)
        ),
    )
    .unwrap();
    fs::write(boot.join("vmlinuz"), b"working kernel").unwrap();
    fs::write(
        boot.join("settings.toml"),
        format!(
            r#"
{}
[enrollment]
binary = "BOOTX64.EFI"
unsigned_image = "unused.efi"
key = "unused.key"
certificate = "unused.crt"
"#,
            settings(boot)
        ),
    )
    .unwrap();
    let result = command(boot, "menu")
        .args([
            "add",
            "Linux",
            "--kernel",
            "boot():/vmlinuz",
            "--dry-run",
            "--json",
            "--color",
            "never",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let out = json(&result);
    assert_eq!(out["error"]["code"], "enrollment_reference");
    assert_eq!(out["error"]["target"], TARGET);
    let diagnostics = String::from_utf8(result.stderr).unwrap();
    assert!(
        diagnostics.contains("candidate configuration")
            && diagnostics.contains("path: boot():/vmlinuz")
    );
    assert!(!diagnostics.contains('\x1b'));
    assert_eq!(fs::read_to_string(config).unwrap(), "# before\n");
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
}

#[test]
fn human_publication_handles_non_utf8_rollback_paths() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path().join(OsString::from_vec(b"boot-\xff".to_vec()));
    fs::create_dir(&boot).unwrap();
    let current = "/Linux\nprotocol: linux\npath: boot():/vmlinuz\n";
    fs::write(boot.join("limine.conf"), current).unwrap();
    fs::write(
        boot.join("settings.toml"),
        format!("boot = \".\"\nconfig = \"limine.conf\"\ntargets = [{TARGET:?}]\n"),
    )
    .unwrap();
    let output = success(
        command(&boot, "menu")
            .args(["edit", "Linux", "--title", "Renamed"])
            .output()
            .unwrap(),
    );
    assert!(
        output
            .lines()
            .next()
            .unwrap()
            .ends_with("Published deployment")
    );
    assert!(output.contains("Rollback config") && output.contains("boot-�"));
    assert!(
        fs::read_to_string(boot.join("limine.conf"))
            .unwrap()
            .starts_with("/Renamed\n")
    );
    assert_eq!(
        fs::read_to_string(
            fs::read_dir(boot.join("EFI/Bootsmith/.state/root/backups"))
                .unwrap()
                .map(Result::unwrap)
                .find(|entry| entry.file_type().unwrap().is_dir())
                .unwrap()
                .path()
                .join("limine.conf")
        )
        .unwrap(),
        current
    );
}

#[test]
fn dry_run_and_apply_both_check_the_esp_reserve() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let current = "/Linux\nprotocol: linux\npath: boot():/vmlinuz\n";
    fs::write(boot.join("limine.conf"), current).unwrap();
    fs::write(
        boot.join("settings.toml"),
        format!(
            "{}\n[retention]\nminimum_free_bytes = 9000000000000000000\nkeep_previous = 1\n",
            settings(boot),
        ),
    )
    .unwrap();
    for flags in [&["--dry-run"][..], &[]] {
        let output = command(boot, "menu")
            .args(["edit", "Linux", "--title", "New", "--json"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(json(&output)["error"]["code"], "insufficient_space");
        assert_eq!(
            fs::read_to_string(boot.join("limine.conf")).unwrap(),
            current
        );
        assert!(!boot.join("EFI/Bootsmith/.state/root/backups").exists());
    }
}

#[test]
fn update_preview_rejects_uki_with_a_bios_target_before_building() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let modules = boot.join("modules/6.1");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join("pkgbase"), "linux\n").unwrap();
    fs::write(modules.join("vmlinuz"), b"fixture").unwrap();
    fs::write(modules.join("modules.builtin"), b"fixture").unwrap();
    fs::write(boot.join("limine.conf"), "# unchanged\n").unwrap();
    fs::write(boot.join("cmdline"), "root=UUID=fixture\n").unwrap();
    let pacman = boot.join("pacman");
    fs::write(
        &pacman,
        b"#!/bin/sh\ntest \"$1\" = -Ql && printf 'linux %s/pkgbase\\n' \"$FIXTURE_MODULES\"\n",
    )
    .unwrap();
    fs::set_permissions(&pacman, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        boot.join("settings.toml"),
        r#"
boot = "."
config = "limine.conf"
loader = "BOOTX64.EFI"
targets = ["UEFI/x86-64/x86-64", "BIOS/x86-64/ia-32"]
[esp]
filesystem_uuid = "1234-ABCD"
[hook]
generator = "dracut"
group = "Fixture"
modules = "modules"
machine = "1234567890abcdef1234567890abcdef"
producer_store = "store"
[hook.uki]
cmdline = "cmdline"
"#,
    )
    .unwrap();
    let output = command(boot, "update")
        .env("PATH", boot)
        .env("FIXTURE_MODULES", &modules)
        .args(["--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json(&output)["error"]["code"], "uki_on_bios");
    assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
    assert!(!boot.join("store").exists());
}

#[test]
fn show_and_check_share_effective_firmware_and_directory_options() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    fs::write(
        boot.join("limine.conf"),
        concat!(
            "timeout: no\n/Group\nprotocol: linux\nif_fw_type: BIOS\ncmdline: ignored\n",
            "//Firmware\nprotocol: efi_boot_entry\nentry: Useful Firmware Name\nentry: shadowed\n",
        ),
    )
    .unwrap();
    let run = |operation, selector| {
        let output = command(boot, "menu")
            .args([operation, selector, "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        json(&output)
    };
    let firmware = run("show", "Group/Firmware");
    let options = firmware["result"]["options"].as_array().unwrap();
    assert!(
        options
            .iter()
            .any(|option| option["key"] == "entry" && option["value"] == "Useful Firmware Name")
    );
    assert!(options.iter().all(|option| option["value"] != "shadowed"));
    let folder = run("show", "Group");
    assert_eq!(folder["result"]["options"], serde_json::json!([]));
    assert!(folder["result"]["command_line"].is_null());
    let output = command(boot, "menu")
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        json(&output)["result"]["counts"],
        serde_json::json!({"warnings": 4, "errors": 0})
    );
}

#[test]
fn refresh_updates_hashes_without_applying_global_settings_or_replacing_files() {
    let temp = tempfile::tempdir().unwrap();
    let boot = temp.path();
    let file = boot.join("old-managed-name");
    let wallpaper = boot.join("background.qoi");
    let config = boot.join("limine.conf");
    fs::write(&file, b"edited bytes").unwrap();
    fs::write(&wallpaper, b"wallpaper bytes").unwrap();
    let before = format!(
        "timeout: 4\nwallpaper: boot():/background.qoi\n/Linux\nprotocol: linux\npath: boot():/old-managed-name#{}\n",
        hash_bytes(b"old bytes")
    );
    fs::write(&config, &before).unwrap();
    fs::write(
        boot.join("settings.toml"),
        format!("{}\n[limine]\ntimeout = 11\n", settings(boot)),
    )
    .unwrap();
    let preview = command(boot, "refresh")
        .args(["--role", "kernel", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let candidate = json(&preview)["result"]["candidate_config"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(candidate.contains(&format!("old-managed-name#{}", hash_bytes(b"edited bytes"))));
    assert!(candidate.contains("wallpaper: boot():/background.qoi\n"));
    assert_eq!(fs::read_to_string(&config).unwrap(), before);
    let output = command(boot, "refresh")
        .args(["--color", "always", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(json(&output)["result"]["changed"], true);
    let updated = fs::read_to_string(config).unwrap();
    assert!(updated.starts_with("timeout: 4\n"));
    assert!(updated.contains(&format!(
        "wallpaper: boot():/background.qoi#{}",
        hash_bytes(b"wallpaper bytes")
    )));
    assert!(updated.contains(&format!(
        "path: boot():/old-managed-name#{}",
        hash_bytes(b"edited bytes")
    )));
    assert_eq!(fs::read(file).unwrap(), b"edited bytes");
    assert_eq!(fs::read(wallpaper).unwrap(), b"wallpaper bytes");
}

#[test]
fn edit_rejects_unsupported_destinations_before_preview_or_apply() {
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let original = boot.join("limine.conf");
    let other = boot.join("other.conf");
    let missing = boot.join("missing.conf");
    let menu = "/Original\nprotocol: linux\npath: boot():/kernel\n";
    for path in [&original, &other] {
        fs::write(path, menu).unwrap();
    }
    for path in [&other, &missing] {
        for preview in [true, false] {
            let mut cmd = command(boot, "menu");
            cmd.args([
                "edit",
                "Original",
                "--title",
                "Changed",
                "--json",
                "--boot-config",
            ])
            .arg(path);
            if preview {
                cmd.arg("--dry-run");
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert_eq!(json(&out)["error"]["code"], "invalid_usage");
            for path in [&original, &other] {
                assert_eq!(fs::read_to_string(path).unwrap(), menu);
            }
            assert!(!missing.exists());
            assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
        }
    }
}

#[test]
fn inspection_respects_explicit_overrides_and_rejects_competing_targets() {
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let other = boot.join("other.conf");
    fs::write(
        boot.join("limine.conf"),
        "/Original\nprotocol: linux\npath: boot():/a\n",
    )
    .unwrap();
    fs::write(&other, "/Other\nprotocol: linux\npath: boot():/b\n").unwrap();
    let out = command(boot, "menu")
        .arg("list")
        .arg("--boot-config")
        .arg(&other)
        .output()
        .unwrap();
    let list = success(out);
    assert!(list.contains("Other") && !list.contains("Original"));
    let conflict = command(boot, "menu")
        .args([
            "list",
            "--target",
            TARGET,
            "--boot-target",
            TARGET,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert_eq!(json(&conflict)["error"]["code"], "invalid_usage");
}

#[test]
fn json_usage_and_help_are_distinct() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["--json", "rebuild", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["error"]["code"], "invalid_usage");
    for (name, phrase) in [
        ("update", "missing managed loader"),
        ("reset", "before-repair"),
        ("rebuild", "one kernel"),
        ("refresh", "without rebuilding"),
    ] {
        assert!(success(run(&[name, "--help"])).contains(phrase));
    }
    assert!(success(run(&["--version"])).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn mixed_builds_report_only_entries_preserved_in_the_published_menu() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("trial's output");
    fs::write(root.join("settings.toml"), "[hook]\nmodules='modules'\ngenerator='booster'\ngroup='Trial'\ncmdline='rw'\nmachine='1234567890abcdef1234567890abcdef'\n").unwrap();
    for (name, script) in [
        (
            "pacman",
            r#"for file in "$ROOT"/modules/*/pkgbase; do printf 'linux %s\n' "$file"; done"#,
        ),
        (
            "booster",
            r#"case "$*" in *6.2*|*6.3*) test -f "$ROOT/fail" && exit 1;; esac
for destination do :; done
printf initramfs > "$destination""#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let add = |version: &str, base: &str| {
        let dir = root.join("modules").join(version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkgbase"), base).unwrap();
        fs::write(dir.join("vmlinuz"), base).unwrap();
    };
    let run = || {
        command(root, "update")
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("ROOT", root)
            .env("PATH", root)
            .args(["--json", "--generator", "booster", "--jobs", "1"])
            .output()
            .unwrap()
    };
    add("6.1", "linux");
    add("6.2", "linux-lts");
    success(run());
    add("6.3", "linux-zen");
    fs::write(root.join("fail"), "").unwrap();
    let out = run();
    let value = json(&out);
    assert_eq!(out.status.code(), Some(1), "{value}");
    assert_eq!(value["status"], "partial", "{value}");
    assert_eq!(value["result"]["built"], 1);
    let menu = fs::read_to_string(output.join("boot/limine.conf")).unwrap();
    for (base, retained) in [("linux-lts", true), ("linux-zen", false)] {
        let failure = value["result"]["failures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["pkgbase"] == base)
            .unwrap();
        assert_eq!(failure["retained_entry"], retained);
        assert_eq!(menu.contains(&format!("//{base}\n")), retained);
        let retry = format!(
            "LIMINE_BOOTSMITH_OUTPUT_DIR='{}/trial'\\''s output' limine-bootsmith rebuild {base} --settings {}/settings.toml --generator booster --jobs 1",
            root.display(),
            root.display()
        );
        assert_eq!(failure["retry"], retry);
        assert!(String::from_utf8_lossy(&out.stderr).contains(&retry));
        assert!(
            value["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains(&retry))
        );
    }

    // Replay the advertised command from another working directory.
    fs::remove_file(root.join("fail")).unwrap();
    std::os::unix::fs::symlink(support::binary(), root.join("limine-bootsmith")).unwrap();
    let retry = value["result"]["failures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["pkgbase"] == "linux-zen")
        .unwrap()["retry"]
        .as_str()
        .unwrap();
    success(
        Command::new("/bin/sh")
            .env("BOOTSMITH_CLI_FIXTURE", "1")
            .arg("-c")
            .arg(retry)
            .env("ROOT", root)
            .env("PATH", root)
            .env_remove("LIMINE_BOOTSMITH_OUTPUT_DIR")
            .current_dir(&output)
            .output()
            .unwrap(),
    );
    assert!(
        fs::read_to_string(output.join("boot/limine.conf"))
            .unwrap()
            .contains("//linux-zen\n")
    );
}

#[test]
fn update_warns_but_explicit_cleanup_fails_when_a_retired_file_cannot_be_deleted() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("output");
    let retired = output.join("boot/EFI/Bootsmith/.state/root/backups/.staging-ABC123");
    fs::create_dir_all(&retired).unwrap();
    fs::write(output.join("boot/kernel"), "kernel").unwrap();
    fs::write(
        output.join("boot/limine.conf"),
        "/Linux\nprotocol: linux\npath: boot():/kernel\n",
    )
    .unwrap();
    fs::write(retired.join("limine.conf"), "# unused").unwrap();
    fs::create_dir(root.join("modules")).unwrap();
    fs::write(
        root.join("settings.toml"),
        "[hook]\nmodules='modules'\ngroup='Trial'\nmachine='1234567890abcdef1234567890abcdef'\n",
    )
    .unwrap();
    let pacman = root.join("pacman");
    fs::write(&pacman, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(pacman, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |cmd: &str| {
        command(root, cmd)
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("PATH", root)
            .args(["--json"])
            .output()
            .unwrap()
    };
    fs::set_permissions(&retired, fs::Permissions::from_mode(0o555)).unwrap();
    // Privileged test runners can bypass file permissions. The deployment
    // observer test also injects the denial independently of host privileges.
    if fs::write(retired.join("probe"), "").is_ok() {
        return;
    }
    let update = run("update");
    let cleanup = run("cleanup");
    fs::set_permissions(&retired, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(update.status.code(), Some(0), "{:?}", json(&update));
    assert_eq!(json(&update)["status"], "ok");
    assert!(
        json(&update)["warnings"]
            .to_string()
            .contains("could not delete")
    );
    assert_eq!(cleanup.status.code(), Some(1));
    assert!(
        json(&cleanup)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("could not delete")
    );
    success(run("cleanup"));
    assert!(!retired.exists());
}

#[test]
fn discovered_generators_build_independently_and_respect_overrides() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("trial");
    let modules = root.join("modules/6.1");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join("pkgbase"), "linux").unwrap();
    fs::write(modules.join("vmlinuz"), "kernel").unwrap();
    let configure = |extra: &str| {
        fs::write(root.join("settings.toml"), format!(
            "[hook]\nmodules='modules'\ngroup='Trial'\ncmdline='rw'\nmachine='1234567890abcdef1234567890abcdef'\n{extra}\n"
        )).unwrap();
    };
    configure("");
    let install = |name: &str, script: &str| {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    install(
        "pacman",
        r#"printf 'linux %s/modules/6.1/pkgbase\n' "$ROOT""#,
    );
    let run = |args: &[&str]| {
        command(root, "update")
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("ROOT", root)
            .env("PATH", root)
            .args(["--json"])
            .args(args)
            .output()
            .unwrap()
    };
    fs::create_dir_all(output.join("boot")).unwrap();
    let missing = run(&["--dry-run"]);
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stdout).contains("no initramfs generator"),
        "{missing:?}"
    );
    for name in ["dracut", "booster", "mkinitcpio"] {
        install(
            name,
            r#"
case "$0" in *booster) test -f "$ROOT/fail" && exit 1;; esac
for destination do :; done
printf '%s' "$0" > "$destination""#,
        );
    }
    let preview = run(&["--dry-run"]);
    let plan = &json(&preview)["result"];
    assert_eq!(
        plan["generators"],
        serde_json::json!(["mkinitcpio", "booster", "dracut"]),
        "{plan}"
    );
    assert!(plan.get("generator").is_none());
    assert_eq!(plan["builds"].as_array().unwrap().len(), 3);
    success(run(&[]));
    let menu = || fs::read_to_string(output.join("boot/limine.conf")).unwrap();
    let before = menu();
    assert_eq!(before.matches("comment: Linux 6.1\n").count(), 3);
    let titles = before
        .lines()
        .filter(|l| l.starts_with("//"))
        .collect::<Vec<_>>();
    assert_eq!(
        titles,
        [
            "//linux (mkinitcpio)",
            "//linux (Booster)",
            "//linux (dracut)"
        ]
    );
    success(run(&[]));
    assert_eq!(menu(), before);

    configure("fallback = ['linux']");
    fs::write(root.join("fail"), "").unwrap();
    let partial = run(&[]);
    let value = json(&partial);
    assert_eq!(value["status"], "partial", "{value}");
    assert_eq!(value["result"]["built"], 4);
    let failure = &value["result"]["failures"][0];
    assert_eq!(failure["generator"], "booster");
    assert_eq!(failure["retained_entry"], true);
    assert_eq!(menu().matches("#@bootsmith entry linux/booster").count(), 1);
    assert_eq!(menu().matches(" fallback\n").count(), 2);
    fs::remove_file(root.join("fail")).unwrap();
    success(run(&[]));
    assert_eq!(menu().matches(" fallback\n").count(), 3);
    let kernel_dir = output.join("boot/EFI/Bootsmith/kernels/linux");
    assert_eq!(fs::read_dir(kernel_dir.join("vmlinuz")).unwrap().count(), 1);
    for role in [
        "booster",
        "dracut",
        "mkinitcpio",
        "booster-fallback",
        "dracut-fallback",
        "mkinitcpio-fallback",
    ] {
        assert_eq!(
            fs::read_dir(kernel_dir.join(role)).unwrap().count(),
            1,
            "{role}"
        );
    }
    let report = command(root, "storage")
        .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
        .args(["--details", "--json"])
        .output()
        .unwrap();
    assert!(report.status.success(), "{report:?}");
    let result = &json(&report)["result"];
    let kernel = result["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().unwrap().contains("/vmlinuz/"))
        .unwrap();
    assert!(kernel["consumers"].as_array().unwrap().len() >= 6);

    configure("generator = ['dracut','booster']");
    let preview = run(&["--dry-run"]);
    assert_eq!(
        json(&preview)["result"]["generators"],
        serde_json::json!(["dracut", "booster"])
    );

    configure("generator = ['dracut','booster']\n[kernels.linux]\ngenerator = 'mkinitcpio'");
    let preview = run(&["--dry-run"]);
    let plan = &json(&preview)["result"];
    assert_eq!(plan["builds"].as_array().unwrap().len(), 1);
    assert_eq!(plan["builds"][0]["generator"], "mkinitcpio");
    assert_eq!(plan["generators"], serde_json::json!(["mkinitcpio"]));
    let forced = run(&["--dry-run", "--generator", "booster"]);
    assert_eq!(
        json(&forced)["result"]["generators"],
        serde_json::json!(["booster"])
    );
}

#[test]
fn fresh_pruning_waits_for_publication_and_cleanup_reuses_the_same_proof() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("trial");
    let boot = output.join("boot");
    let store = output.join("kernels");
    let modules = root.join("modules/6.1");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join("pkgbase"), "linux").unwrap();
    let kernel = modules.join("vmlinuz");
    fs::write(&kernel, "kernel one").unwrap();
    let settings = "[hook]\nmodules='modules'\ngroup='Trial'\ncmdline='rw'\ngenerator='booster'\nmachine='1234567890abcdef1234567890abcdef'\n";
    fs::write(root.join("settings.toml"), settings).unwrap();
    for (name, script) in [
        (
            "pacman",
            r#"printf 'linux %s/modules/6.1/pkgbase\n' "$ROOT""#,
        ),
        (
            "booster",
            r#"test -f "$ROOT/fail" && exit 1
for destination do :; done
printf 'initrd' > "$destination""#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| {
        command(root, args[0])
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("ROOT", root)
            .env("PATH", root)
            .args(&args[1..])
            .arg("--json")
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let out = run(args);
        let data = json(&out);
        assert!(out.status.success(), "{args:?} {data}");
        data["result"].clone()
    };
    ok(&["update"]);
    let config = boot.join("limine.conf");
    let before = fs::read(&config).unwrap();
    let repair = boot.join("EFI/Bootsmith/.state/root/before-repair.conf");
    let old = fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.join("entries.toml").is_file())
        .unwrap();
    let inventory = boot.join("EFI/Bootsmith/.state/root/inventory.toml");
    let missing = root.join("missing.toml");
    fs::rename(&inventory, &missing).unwrap();
    let blocked = run(&["cleanup", "--all"]);
    assert!(!blocked.status.success(), "{}", json(&blocked));
    assert!(old.exists());
    fs::rename(&missing, &inventory).unwrap();

    let foreign_build = store.join(".bootsmith-build-aBc123");
    let foreign_stage = store.join(".bootsmith-stage-bCd456");
    fs::create_dir(&foreign_build).unwrap();
    fs::create_dir(&foreign_stage).unwrap();
    fs::write(foreign_build.join("vmlinuz"), "private").unwrap();
    fs::write(foreign_stage.join("entries.toml"), "private").unwrap();
    let workspace = store.join(".bootsmith-work/1234567890abcdef1234567890abcdef");
    let temp_build = workspace.join("build-aBc123");
    let temp_stage = workspace.join("stage-bCd456");
    fs::create_dir(&temp_stage).unwrap();
    fs::write(temp_stage.join(".tmpABC123"), "interrupted").unwrap();
    fs::create_dir(&temp_build).unwrap();
    fs::write(temp_build.join("vmlinuz"), "stale").unwrap();
    fs::create_dir_all(temp_build.join("normal/tmp")).unwrap();
    fs::write(temp_build.join("normal/tmp/dracut.log"), "stale").unwrap();
    let foreign = store.join("personal");
    fs::create_dir(&foreign).unwrap();
    fs::write(&kernel, "kernel two").unwrap();
    assert_eq!(
        ok(&["reset", "--prune", "--dry-run"])["prune_after_publication"],
        true
    );
    fs::write(root.join("fail"), "").unwrap();
    assert!(!run(&["reset", "--prune"]).status.success());
    assert_eq!(before, fs::read(&config).unwrap());
    assert!(old.exists() && temp_build.exists() && !repair.exists());
    fs::remove_file(root.join("fail")).unwrap();
    let published = ok(&["reset", "--prune"]);
    let backups = boot.join("EFI/Bootsmith/.state/root/backups");
    assert!(!backups.exists());
    let report = &published["publication"]["retention"];
    assert_eq!(report["builds"].as_array().unwrap().len(), 1, "{published}");
    assert!(report["reclaimed_bytes"].as_u64().unwrap() > 0);
    assert!(!old.exists() && !temp_build.exists() && !repair.exists());
    assert!(foreign.exists());
    assert_eq!(fs::read_dir(&store).unwrap().count(), 5);
    assert!(!temp_stage.exists());
    assert!(foreign_build.join("vmlinuz").exists() && foreign_stage.join("entries.toml").exists());
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains(&hash_bytes(b"kernel two").to_string())
    );
    let retry = ok(&["reset", "--prune"]);
    let retention = &retry["publication"]["retention"];
    assert_eq!(retention["reclaimed_bytes"], 0, "{retry}");
    assert!(retention["repair_backup"].is_null());
    assert!(!repair.exists());

    let previous = fs::read(&config).unwrap();
    fs::write(&kernel, "kernel three").unwrap();
    ok(&["reset"]);
    assert_eq!(fs::read(&repair).unwrap(), previous);
    ok(&["reset"]);
    assert_eq!(fs::read(&repair).unwrap(), previous);
    fs::write(
        root.join("settings.toml"),
        format!("{settings}\n[retention]\nkeep_previous=0\ncomplete_inventory=true\n"),
    )
    .unwrap();
    let ordinary = ok(&["cleanup", "--complete-inventory", "--dry-run"]);
    assert_eq!(ordinary["artifacts"], serde_json::json!([]), "{ordinary}");
    assert!(ordinary["repair_backup"].is_null());
    let storage = ok(&["storage"]);
    assert_eq!(storage["reclaimable"], 0);
    assert!(storage["rollback_only"].as_u64().unwrap() > 0);
    fs::write(root.join("settings.toml"), settings).unwrap();
    let preview = ok(&["cleanup", "--all", "--dry-run"]);
    assert!(preview["would_change"].as_bool().unwrap());
    assert!(repair.exists());
    assert_eq!(preview["backup_store"], backups.to_str().unwrap());
    assert!(backups.join(".order.toml").is_file());
    let pin = preview["generations"][0].as_str().unwrap();
    fs::write(
        root.join("settings.toml"),
        format!("{settings}\n[retention]\nkeep_previous=0\npinned_backups=[{pin:?}]\n"),
    )
    .unwrap();
    let pinned = ok(&["cleanup", "--all", "--dry-run"]);
    assert!(pinned["backup_store"].is_null());
    assert_eq!(pinned["generations"], serde_json::json!([]));
    assert_eq!(pinned["builds"], serde_json::json!([]));
    assert_eq!(pinned["artifacts"], serde_json::json!([]));
    fs::write(root.join("settings.toml"), settings).unwrap();
    let active_build = fs::File::open(&store).unwrap();
    active_build.lock_shared().unwrap();
    assert!(!run(&["cleanup", "--all"]).status.success());
    assert!(repair.exists() && Path::new(pin).exists());
    drop(active_build);
    let cleanup = ok(&["cleanup", "--all"]);
    for key in [
        "artifacts",
        "generations",
        "backup_store",
        "builds",
        "repair_backup",
        "reclaimed_bytes",
    ] {
        assert_eq!(preview[key], cleanup[key], "{key}");
    }
    assert!(!repair.exists() && !backups.exists());
    assert_eq!(ok(&["cleanup", "--all"])["changed"], false);
    assert_eq!(fs::read_dir(&store).unwrap().count(), 5);
    assert!(!temp_stage.exists());
    assert!(foreign_build.join("vmlinuz").exists() && foreign_stage.join("entries.toml").exists());
    let damaged = store.join("a".repeat(128));
    fs::create_dir(&damaged).unwrap();
    fs::write(damaged.join("entries.toml"), "damaged").unwrap();
    fs::write(&kernel, "kernel four").unwrap();
    let partial = run(&["reset", "--prune"]);
    assert!(!partial.status.success());
    let data = json(&partial);
    assert!(
        data["result"]["publication"]["retention"]["blockers"]
            .to_string()
            .contains("unverified build"),
        "{data}"
    );
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains(&hash_bytes(b"kernel four").to_string())
    );
    assert_eq!(
        fs::read_to_string(damaged.join("entries.toml")).unwrap(),
        "damaged"
    );
    fs::rename(damaged, store.join("quarantine")).unwrap();
    assert_eq!(ok(&["cleanup", "--all"])["changed"], false);
    ok(&["reset"]);
    fs::write(&repair, "# user's replacement\n").unwrap();
    ok(&["cleanup", "--all"]);
    assert_eq!(
        fs::read_to_string(&repair).unwrap(),
        "# user's replacement\n"
    );
}

#[test]
fn discovery_and_planning_preserve_uncertain_entries() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("trial");
    let config = output.join("boot/limine.conf");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let second = root.join("modules/6.2");
    for version in ["6.1", "6.2"] {
        let dir = root.join("modules").join(version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkgbase"), "linux").unwrap();
        fs::write(dir.join("vmlinuz"), version).unwrap();
    }
    fs::write(root.join("settings.toml"),"[hook]\nmodules='modules'\ngroup='Trial'\ncmdline='rw'\ngenerator='booster'\nmachine='1234567890abcdef1234567890abcdef'\n").unwrap();
    for (name, script) in [
        (
            "pacman",
            r#"for v in 6.1 6.2; do echo "linux $ROOT/modules/$v/pkgbase"; done"#,
        ),
        (
            "booster",
            r#"echo started >> "$ROOT/calls"; for destination do :; done; printf initrd > "$destination""#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| {
        command(root, args[0])
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .env("ROOT", root)
            .env("PATH", root)
            .args(&args[1..])
            .arg("--json")
            .output()
            .unwrap()
    };
    for args in [&["update", "--dry-run"][..], &["update"]] {
        let out = run(args);
        assert!(!out.status.success());
        assert!(json(&out).to_string().contains("same pkgbase"));
        assert!(!root.join("calls").exists());
    }
    let base = second.join("pkgbase");
    fs::write(&base, "linux-lts").unwrap();
    success(run(&["update"]));
    let before = fs::read(&config).unwrap();
    fs::remove_file(&base).unwrap();
    symlink("pkgbase", &base).unwrap();
    for args in [&["update"][..], &["reset"], &["reset", "--dry-run"]] {
        let out = run(args);
        assert!(!out.status.success());
        assert!(json(&out).to_string().contains("pkgbase"));
        assert_eq!(fs::read(&config).unwrap(), before);
    }
    fs::remove_file(&base).unwrap();
    assert!(!run(&["reset"]).status.success());
    fs::rename(&config, root.join("saved")).unwrap();
    assert!(!run(&["update"]).status.success());
    assert!(!config.exists());
    fs::rename(root.join("saved"), &config).unwrap();
    fs::write(&base, "linux-lts").unwrap();
    symlink("modules.builtin", second.join("modules.builtin")).unwrap();
    fs::write(root.join("modules/6.1/vmlinuz"), "new").unwrap();
    let preview = run(&["update", "--dry-run"]);
    assert!(!preview.status.success());
    let preview = json(&preview);
    assert_eq!(
        preview["result"]["discovery_issues"][0]["pkgbase"],
        "linux-lts"
    );
    let partial = run(&["update"]);
    assert!(!partial.status.success());
    let result = json(&partial);
    assert_eq!(result["result"]["built"], 1, "{result}");
    assert_eq!(
        result["result"]["discovery_issues"][0]["pkgbase"],
        "linux-lts"
    );
    assert!(fs::read_to_string(&config).unwrap().contains("linux-lts"));
    success(run(&["rebuild", "linux", "--dry-run"]));
    success(run(&["rebuild", "linux"]));
    let queue = output
        .join("boot/EFI/Bootsmith/.state/root/machines/removals-1234567890abcdef1234567890abcdef");
    fs::create_dir_all(queue.parent().unwrap()).unwrap();
    fs::write(&queue, "linux-old\n").unwrap();
    let calls = fs::read(root.join("calls")).unwrap();
    let preview = run(&["rebuild", "linux", "--dry-run"]);
    assert!(!preview.status.success());
    assert_eq!(fs::read(root.join("calls")).unwrap(), calls);
    assert_eq!(fs::read_to_string(&queue).unwrap(), "linux-old\n");
    let applied = run(&["rebuild", "linux"]);
    assert!(!applied.status.success());
    for out in [&preview, &applied] {
        let data = json(out);
        assert_eq!(data["status"], "partial", "{data}");
        assert_eq!(
            data["result"]["discovery_issues"],
            result["result"]["discovery_issues"]
        );
    }
    assert_eq!(fs::read_to_string(&queue).unwrap(), "linux-old\n");
    fs::remove_file(second.join("modules.builtin")).unwrap();
    success(run(&["update"]));
    assert!(!queue.exists());
}

#[test]
fn offline_format_and_manual_entries_preserve_authored_sections() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("offline.conf");
    let section = "# Begin Bootsmith settings entries\r\n/Generated\nprotocol:linux\npath: boot():/generated\n#@bootsmith-settings test\n# End Bootsmith settings entries\n";
    let source = format!(" timeout:5\r\n{section}");
    fs::write(&file, &source).unwrap();
    let run = |action: &str, options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", "")
            .args(["config", action])
            .arg(&file)
            .args(options)
            .output()
            .unwrap()
    };
    assert_eq!(run("fmt", &["--check"]).status.code(), Some(1));
    let formatted = success(run("fmt", &["--stdout"]));
    assert_eq!(formatted, format!("timeout: 5\r\n{section}"));
    assert_eq!(fs::read_to_string(&file).unwrap(), source);
    success(run("fmt", &[]));
    success(run("fmt", &["--check"]));
    success(run(
        "add",
        &["Manual", "--target", TARGET, "--kernel", "boot():/manual"],
    ));
    let saved = fs::read_to_string(&file).unwrap();
    assert!(saved.contains(section), "{saved}");
    assert!(saved.find("/Manual").unwrap() > saved.find(section).unwrap());
    for (name, args) in [
        (
            "edit",
            vec!["Generated", "--target", TARGET, "--title", "No"],
        ),
        ("remove", vec!["Generated", "--target", TARGET]),
    ] {
        assert!(!run(name, &args).status.success());
        assert_eq!(fs::read_to_string(&file).unwrap(), saved);
    }
    let malformed = saved.replace("# End Bootsmith settings entries", "");
    fs::write(&file, &malformed).unwrap();
    assert!(
        !run("remove", &["Manual", "--target", TARGET])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), malformed);
}

#[test]
fn local_history_restores_exact_bytes_and_rejects_missing_artifacts_and_bad_ids() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let installed = root.join("installed");
    let output = root.join("trial's output");
    let boot = output.join("boot");
    fs::create_dir_all(&boot).unwrap();
    fs::create_dir(&installed).unwrap();
    fs::write(installed.join("limine.conf"), "installed").unwrap();
    let config = boot.join("limine.conf");
    let source = "/Linux\r\nprotocol:linux\r\npath:boot():/kernel";
    fs::write(&config, source).unwrap();
    fs::write(boot.join("kernel"), "kernel").unwrap();
    let run = |args: &[&str]| {
        command(&installed, "menu")
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .args(args)
            .output()
            .unwrap()
    };
    let store = boot.join("EFI/Bootsmith/.state/root/backups");
    assert!(success(run(&["backup", "list"])).contains("No retained"));
    assert!(!store.exists());
    success(run(&["fmt"]));
    let formatted = fs::read_to_string(&config).unwrap();
    assert_eq!(
        formatted,
        "/Linux\r\n    protocol: linux\r\n    path: boot():/kernel"
    );
    let history = run(&["backup", "list", "--json"]);
    let records = json(&history);
    let records = records["result"]["backups"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["active"], false);
    let id = records[0]["id"].as_str().unwrap();
    let index = store.join(".order.toml");
    let order = fs::read(&index).unwrap();
    success(run(&["fmt"]));
    assert_eq!(success(run(&["backup", "show", id])), source);
    let diff = success(run(&["backup", "diff", id]));
    assert!(
        diff.contains("-    protocol: linux\r\n") && diff.contains("+protocol:linux\r\n"),
        "{diff}"
    );
    for selector in [&id[..8], "../other"] {
        assert!(!run(&["backup", "restore", selector]).status.success());
    }
    fs::remove_file(boot.join("kernel")).unwrap();
    let fail = run(&["backup", "restore", "--previous"]);
    assert!(!fail.status.success());
    assert!(
        String::from_utf8_lossy(&fail.stderr).contains(&format!("menu backup restore {id}")),
        "{fail:?}"
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), formatted);
    assert_eq!(fs::read(&index).unwrap(), order);
    fs::write(boot.join("kernel"), "kernel").unwrap();
    success(run(&["backup", "restore", "--previous"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), source);
    let restored = fs::read(&index).unwrap();
    success(run(&["backup", "restore", id]));
    assert_eq!(fs::read(&index).unwrap(), restored);
    success(run(&["backup", "restore", "--previous"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), formatted);
    fs::write(store.join(id).join("limine.conf"), "damaged").unwrap();
    for args in [
        vec!["backup", "show", id],
        vec!["backup", "restore", "--previous"],
        vec!["backup", "restore", id],
    ] {
        assert!(!run(&args).status.success());
    }
    assert_eq!(fs::read_to_string(&config).unwrap(), formatted);
    assert_eq!(
        fs::read_to_string(installed.join("limine.conf")).unwrap(),
        "installed"
    );
    assert!(!installed.join("EFI").exists());
    assert!(!output.join("kernels").exists());
}

#[test]
fn format_and_restore_reenroll_the_installed_version_only_on_change() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let config = boot.join("limine.conf");
    let loader = boot.join("BOOTX64.EFI");
    let kernel = boot.join("kernel");
    fs::write(&kernel, "kernel").unwrap();
    let original = format!(
        "/Linux\nprotocol:linux\npath:boot():/kernel#{}\n",
        hash_bytes(b"kernel")
    );
    fs::write(&config, &original).unwrap();
    let mut image = vec![0; 320];
    image[..2].copy_from_slice(b"MZ");
    image[60] = 64;
    image[64..68].copy_from_slice(b"PE\0\0");
    image[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    image[84] = 240;
    image[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    image[156] = 10;
    image.extend(
        format!(
            "installed++CONFIG_B2SUM_SIGNATURE++{}",
            hash_bytes(original.as_bytes())
        )
        .as_bytes(),
    );
    fs::write(&loader, &image).unwrap();
    fs::write(boot.join("new.efi"), b"newer package").unwrap();
    fs::write(boot.join("settings.toml"),format!("{}\n[enrollment]\nbinary='BOOTX64.EFI'\nunsigned_image='new.efi'\nkey='key'\ncertificate='cert'\n",settings(boot))).unwrap();
    for (name, script) in [
        (
            "limine",
            r#"test "$1" = enroll-config || exit 1
/usr/bin/truncate -s -128 "$2"
printf %s "$3" >> "$2""#,
        ),
        (
            "sbsign",
            r#"echo sign >> calls
test ! -f fail && /usr/bin/cp "$7" "$6""#,
        ),
        ("sbverify", "exit 0"),
    ] {
        let path = boot.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| {
        command(boot, "menu")
            .current_dir(boot)
            .env("PATH", boot)
            .args(args)
            .output()
            .unwrap()
    };
    success(run(&["fmt"]));
    let formatted = fs::read(&config).unwrap();
    assert_ne!(formatted, original.as_bytes());
    let published = fs::read(&loader).unwrap();
    assert_eq!(published[..image.len() - 128], image[..image.len() - 128]);
    assert!(published.ends_with(hash_bytes(&formatted).to_string().as_bytes()));
    let list = success(run(&["backup", "list", "--json"]));
    success(run(&["fmt"]));
    assert_eq!(list, success(run(&["backup", "list", "--json"])));
    assert_eq!(fs::read_to_string(boot.join("calls")).unwrap(), "sign\n");
    fs::write(boot.join("fail"), "").unwrap();
    let failed = run(&["backup", "restore", "--previous"]);
    assert!(!failed.status.success());
    assert_eq!(fs::read(&loader).unwrap(), published);
    assert_eq!(fs::read(&config).unwrap(), formatted);
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    let selected = list["result"]["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["active"] == false)
        .unwrap();
    let id = selected["id"].as_str().unwrap();
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains(id),
        "{failed:?}"
    );
    fs::remove_file(boot.join("fail")).unwrap();
    success(run(&["backup", "restore", id]));
    assert_eq!(fs::read(&loader).unwrap(), image);
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    success(run(&["backup", "restore", id]));
    assert_eq!(
        fs::read_to_string(boot.join("calls")).unwrap(),
        "sign\nsign\nsign\n"
    );
    // Interrupt a switch after the config rename. A relative restore must
    // finish that switch and stop, without then selecting the outgoing pair.
    {
        use limine_bootsmith_core::deployment::*;
        use limine_config::{
            Document,
            semantic::{Blake2bDigest, ValidationScope},
        };
        struct PreparedImage(Vec<u8>);
        impl EnrollmentRunner for PreparedImage {
            fn prepare(&mut self, path: &Path, digest: Blake2bDigest) -> std::io::Result<()> {
                assert_eq!(enrolled_digest(&self.0).unwrap(), digest);
                fs::write(path, &self.0)
            }
        }
        let lock = LockedConfig::acquire(boot, &config).unwrap();
        let target = TARGET.parse().unwrap();
        let scope = ValidationScope::Single(target);
        let mut resolver = DiskResolver::new();
        let volume = DiskCoordinate::new(false, 1, 1).unwrap();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    config: volume,
                    boot: volume,
                },
                [LocalVolume::new(volume, boot).unwrap()],
            )
            .unwrap();
        let mut interrupted = false;
        let result = lock
            .prepare(PublicationRequest {
                before: &lock.read().unwrap(),
                candidate: &Document::parse(std::str::from_utf8(&formatted).unwrap()).unwrap(),
                mode: PublicationMode::Enrolled {
                    binary: &loader,
                    runner: &mut PreparedImage(published.clone()),
                },
                artifacts: &[],
                context: Some(DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                }),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut |step, _: &Path| {
                if step == PublishStep::ConfigNamed {
                    interrupted = true;
                    return Err(std::io::Error::other("interrupted"));
                }
                Ok(())
            });
        assert!(interrupted && result.is_err());
    }
    let recovered = run(&["backup", "restore", "--previous", "--json"]);
    assert!(recovered.status.success(), "{recovered:?}");
    assert!(json(&recovered)["result"]["backup"].is_null());
    assert_eq!(fs::read(&config).unwrap(), formatted);
    assert_eq!(fs::read(&loader).unwrap(), published);
    assert_eq!(
        fs::read_to_string(boot.join("calls")).unwrap(),
        "sign\nsign\nsign\n"
    );
}

#[test]
fn standalone_stdin_is_independent_of_host_bindings_and_preserves_a_trailing_section() {
    use std::io::Write;
    let input = "# Begin Bootsmith settings entries\n/Test\nprotocol: linux\npath: boot():/a\n# End Bootsmith settings entries";
    let mut child = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"))
        .env("LIMINE_BOOTSMITH_OUTPUT_DIR", "")
        .args([
            "config",
            "add",
            "-",
            "Manual",
            "--target",
            TARGET,
            "--kernel",
            "boot():/b",
            "--dry-run",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let result = success(child.wait_with_output().unwrap());
    assert!(result.contains(input));
    assert!(result.find("/Manual").unwrap() > result.find("# End").unwrap());
}

#[test]
fn local_output_never_authorizes_installed_or_overlay_operations() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("trial");
    for args in [
        &["install"][..],
        &["hook", "bootstrap"],
        &["hook", "capture-removals"],
        &["hook", "update-menu"],
        &["hook", "rebuild"],
        &["recovery-rollback", "prepare"],
        &["recovery-rollback", "publish"],
    ] {
        let result = command(dir.path(), args[0])
            .args(&args[1..])
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", &output)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(!output.exists());
        assert!(!dir.path().join("EFI").exists());
    }
}

#[test]
fn backup_inspection_survives_a_missing_or_unreadable_active_menu() {
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let config = boot.join("limine.conf");
    let source = "/Linux\nprotocol:linux\npath:boot():/kernel\n";
    fs::write(&config, source).unwrap();
    fs::write(boot.join("kernel"), "kernel").unwrap();
    let run = |args: &[&str]| command(boot, "menu").args(args).output().unwrap();
    success(run(&["fmt"]));
    fs::remove_file(&config).unwrap();
    for contents in [None, Some(vec![0xff])] {
        if let Some(bytes) = &contents {
            fs::write(&config, bytes).unwrap();
        }
        let list = run(&["backup", "list", "--json"]);
        assert!(list.status.success(), "{list:?}");
        let result = json(&list);
        assert!(
            result["warnings"][0]
                .as_str()
                .unwrap()
                .contains("active menu")
        );
        let id = result["result"]["backups"][0]["id"].as_str().unwrap();
        let show = run(&["backup", "show", id]);
        assert!(String::from_utf8_lossy(&show.stderr).contains("active menu"));
        assert_eq!(success(show), source);
        for action in ["diff", "restore"] {
            assert!(!run(&["backup", action, id]).status.success());
        }
        assert_eq!(fs::read(&config).ok(), contents);
    }
}

#[test]
fn plain_restore_rejects_an_unavailable_firmware_identity() {
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let config = boot.join("limine.conf");
    fs::write(&config, format!("/Firmware\nprotocol:efi_boot_entry\nentry: Missing Bootsmith test option\nbootsmith_firmware: {}\n", hash_bytes(b"old device"))).unwrap();
    success(command(boot, "menu").arg("fmt").output().unwrap());
    let active = "/Linux\nprotocol: linux\npath: boot():/kernel\n";
    fs::write(&config, active).unwrap();
    fs::write(boot.join("kernel"), "kernel").unwrap();
    let result = command(boot, "menu")
        .args(["backup", "restore", "--previous"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("firmware entry"),
        "{result:?}"
    );
    assert_eq!(fs::read_to_string(config).unwrap(), active);
}

#[test]
fn checksums_refresh_updates_generated_and_manual_files() {
    let dir = tempfile::tempdir().unwrap();
    let boot = dir.path();
    let config = boot.join("limine.conf");
    let source = "# Begin Bootsmith settings entries\n/Generated\nprotocol: linux\npath: boot():/kernel\n#@bootsmith-settings test\n# End Bootsmith settings entries\n/Manual\nprotocol: linux\npath: boot():/kernel\n";
    fs::write(&config, source).unwrap();
    fs::write(boot.join("kernel"), "kernel").unwrap();
    let expected = source.replace(
        "boot():/kernel",
        &format!("boot():/kernel#{}", hash_bytes(b"kernel")),
    );
    let out = command(boot, "checksums")
        .args(["refresh", "--all", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(json(&out)["result"]["candidate_config"], expected);
    assert_eq!(fs::read_to_string(&config).unwrap(), source);
    success(
        command(boot, "checksums")
            .args(["refresh", "--all"])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read_to_string(config).unwrap(), expected);
}
