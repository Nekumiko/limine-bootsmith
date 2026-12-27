use super::*;
use limine_config::semantic::Blake2bDigest;
use limine_config::semantic::DefaultEntry;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

struct FakeEnroll;
impl EnrollmentRunner for FakeEnroll {
    fn prepare(&mut self, path: &Path, digest: Blake2bDigest) -> io::Result<()> {
        fs::write(
            path,
            format!("EFI data++CONFIG_B2SUM_SIGNATURE++{digest}signed"),
        )
    }
}

#[test]
fn repeated_booster_update_keeps_the_enrolled_pair() -> Outcome<()> {
    // Isolate PATH for the pacman and Booster fixtures.
    if std::env::var_os("BOOTSMITH_DEFAULT_FIXTURE").is_none() {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let modules = root.join("modules/6.1");
        fs::create_dir_all(&modules)?;
        fs::write(modules.join("pkgbase"), "linux-demo")?;
        fs::write(modules.join("vmlinuz"), "linux")?;
        for (name, script) in [
            ("pacman", r#"echo "linux-demo $PWD/modules/6.1/pkgbase""#),
            (
                "booster",
                r#"for output do :; done
printf initramfs > "$output""#,
            ),
        ] {
            let path = root.join(name);
            fs::write(&path, format!("#!/bin/sh\n{script}\n"))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        let status = Command::new(std::env::current_exe()?)
            .arg("repeated_booster_update_keeps_the_enrolled_pair")
            .current_dir(root)
            .env("PATH", root)
            .env("BOOTSMITH_DEFAULT_FIXTURE", "1")
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    let modules = std::env::current_dir()?.join("modules");
    let root = tempfile::tempdir()?;
    let boot = root.path().join("esp");
    fs::create_dir(&boot)?;
    let binary = boot.join("limine_x64.efi");
    fs::write(
        &binary,
        format!("EFI data++CONFIG_B2SUM_SIGNATURE++{}", "0".repeat(128)),
    )?;
    let mut runner = FakeEnroll;
    let wallpaper = root.path().join("fixture-background.qoi");
    fs::write(
        &wallpaper,
        b"qoif\0\0\0\x01\0\0\0\x01\x03\0\xc0\0\0\0\0\0\0\0\x01",
    )?;
    let settings_path = root.path().join("settings.toml");
    let config = boot.join("limine.conf");
    fs::write(
        &settings_path,
        format!(
            r#"
boot={boot:?}
config={config:?}
targets=["UEFI/x86-64/x86-64"]
[hook]
group="Demo Linux"
modules={modules:?}
machine="1234567890abcdef1234567890abcdef"
cmdline="rw"
generator="booster"
producer_store="producer"
[limine]
timeout="3"
remember_last_entry=false
wallpaper={wallpaper:?}
"#
        ),
    )?;
    let mut settings = Settings::load(Some(&settings_path))?.unwrap();
    settings.host = Host::fixture();
    settings.local_output = true;
    let scope = settings.scope()?;
    let resolver = settings.resolver(scope.targets())?;
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let lock = LockedConfig::acquire(&boot, &config)?;
    let mut publish = |cmd: &str| {
        let args = Request::new(if cmd == "install" {
            install()
        } else {
            update()
        });
        execute_update(
            &lock,
            &settings,
            UpdateInvocation {
                args: &args,
                phase: UpdateKind::Build,
                default: DefaultPolicy::Preserve,
                package: None,
                source: MenuSource::CreateIfMissing,
                installation: cmd == "install",
                register: None,
            },
            ManifestPublication {
                context,
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut runner,
                },
                minimum_free_bytes: 1,
            },
            None,
            &mut io::empty(),
        )
        .map(|r| match r {
            ResultData::Updated(result, _) => result,
            _ => panic!(),
        })
    };
    let first = publish("install")?;
    let count = first.built;
    assert!(count > 0);
    let menu = fs::read_to_string(&config)?;
    assert!(menu.contains("/+Demo Linux\n"));
    let check_selection = |text: &str| -> Outcome<()> {
        let doc = Document::parse(text)?;
        let view = doc.semantic(scope.targets()[0])?;
        let DefaultEntry::Resolved { selector, .. } = view.default_entry() else {
            panic!("expected a resolved default in {text}");
        };
        assert_eq!(selector.value.to_string(), "Demo Linux/linux-demo");
        Ok(())
    };
    check_selection(&menu)?;
    let image = fs::read(&binary)?;
    let state = layout::state(&boot, &boot);
    let backups = state.join(layout::BACKUPS);
    let history = || {
        let inventory = if backups.exists() {
            fs::read_dir(&backups)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };
        (
            inventory,
            fs::read(state.join("rollback.toml")).ok(),
            fs::read(state.join("backups/.order.toml")).ok(),
        )
    };
    let initial = history();
    for _ in 0..2 {
        let result = publish("update")?;
        assert_eq!(result.built, count, "{:?}", result.warnings);
        assert!(!result.publication.config_changed && !result.publication.binary_changed);
        let current = fs::read_to_string(&config)?;
        check_selection(&current)?;
        assert_eq!(menu, current);
        assert_eq!(image, fs::read(&binary)?);
        assert_eq!(initial, history());
    }
    fs::write(
        &wallpaper,
        b"qoif\0\0\0\x01\0\0\0\x01\x03\0\xc1\0\0\0\0\0\0\0\x01",
    )?;
    let changed = publish("update")?;
    assert_eq!(changed.built, count);
    assert_ne!(image, fs::read(&binary)?);
    assert_ne!(initial, history());
    assert_eq!(
        enrolled_digest(&fs::read(&binary)?)?,
        hash_bytes(&fs::read(&config)?)
    );
    assert!(fs::read_dir(&backups)?.any(|entry| {
        let dir = entry.unwrap().path();
        fs::read_to_string(dir.join("limine.conf")).ok().as_ref() == Some(&menu)
            && fs::read(dir.join("limine_x64.efi")).ok().as_ref() == Some(&image)
    }));
    Ok(())
}
