use std::fs;
use std::path::Path;

use limine_bootsmith_core::{
    deployment::*,
    managed::{BootVariant, KernelKey, ManagedGroup, MenuUpdatePolicy},
    manifest::{
        ManifestPublication, ProducedBoot, ProducedEntry, ProducedInitrd, ProducerStore,
        plan_manifests,
    },
};
use limine_config::{
    Document, EntryTitle,
    semantic::{BootTarget, ValidationScope},
};

const ARCH: &str = "1234567890abcdef1234567890abcdef";
const OTHER: &str = "abcdef1234567890abcdef1234567890";

fn write(path: &Path, bytes: &[u8]) -> std::path::PathBuf {
    fs::write(path, bytes).unwrap();
    path.into()
}

#[test]
fn producer_replay_keeps_local_early_initrd_references_in_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let boot = root.join("esp");
    fs::create_dir(&boot).unwrap();
    let config = write(&boot.join("limine.conf"), b"# Existing menu\n");
    let external = b"existing early initrd";
    write(&boot.join("early.img"), external);
    let reference = format!("boot():/early.img#{}", hash_bytes(external));
    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);
    let coord = DiskCoordinate::new(false, 1, 1).unwrap();
    let mut resolver = DiskResolver::new();
    resolver
        .add_target(
            target,
            BootMedium::Disk {
                config: coord,
                boot: coord,
            },
            [LocalVolume::new(coord, &boot).unwrap()],
        )
        .unwrap();
    let entry = ProducedEntry::new(
        KernelKey::new("linux".parse().unwrap(), BootVariant::Normal),
        EntryTitle::new("Linux").unwrap(),
        &[target],
        ProducedBoot::LinuxWithInitrds {
            kernel: write(&root.join("kernel"), b"linux bytes"),
            initrds: vec![
                ProducedInitrd::Reference(reference.parse().unwrap()),
                ProducedInitrd::Configured {
                    path: write(&root.join("early-copy"), b"managed early initrd"),
                    origin: root.join("early-copy"),
                },
                ProducedInitrd::Artifact(write(&root.join("initrd"), b"built initrd")),
            ],
            command_line: None,
        },
    );
    let group = ManagedGroup::new(ARCH.parse().unwrap(), EntryTitle::new("Arch").unwrap()).unwrap();
    let store = ProducerStore::open(&root.join("store"), ARCH.parse().unwrap()).unwrap();
    let manifest = store.persist(&group, &[entry], &[]).unwrap();
    let lock = LockedConfig::acquire(&boot, &config).unwrap();
    let before = lock.read().unwrap();
    let plan = plan_manifests(&before, &scope, &[manifest], &MenuUpdatePolicy::default()).unwrap();
    assert_eq!(plan.artifacts().len(), 3);
    let menu = plan.candidate().to_string();
    assert!(menu.find(&reference).unwrap() < menu.find("configured/initrd/").unwrap());
    assert!(menu.find("configured/initrd/").unwrap() < menu.rfind("/initramfs/").unwrap());
    let options = || ManifestPublication {
        context: DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        },
        mode: PublicationMode::Plain,
        minimum_free_bytes: 0,
    };
    assert!(plan.preview(&boot, &config, &before, options()).unwrap());
    write(&boot.join("early.img"), b"changed");
    assert!(
        plan.apply(&lock, &before, options(), &mut NoObserver)
            .is_err()
    );
    assert_eq!(fs::read(config).unwrap(), b"# Existing menu\n");
}

#[test]
fn producer_import_replay_and_removal_share_the_same_compiler() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    let target = "UEFI/x86-64/x86-64".parse::<BootTarget>().unwrap();
    let bios = "BIOS/x86-64/ia-32".parse::<BootTarget>().unwrap();
    let scope = ValidationScope::shared([target, bios]).unwrap();
    let store = ProducerStore::open(&work.join("store"), ARCH.parse().unwrap()).unwrap();
    let group = ManagedGroup::new(ARCH.parse().unwrap(), EntryTitle::new("Arch").unwrap())
        .unwrap()
        .with_priority(75);
    let key = KernelKey::new("linux".parse().unwrap(), BootVariant::Normal);
    let entry = ProducedEntry::new(
        key.clone(),
        EntryTitle::new("Linux").unwrap(),
        &[target, bios],
        ProducedBoot::Linux {
            kernel: write(&work.join("linux"), b"linux bytes"),
            initrds: vec![
                write(&work.join("ucode"), b"early microcode"),
                write(&work.join("initrd"), b"generated initrd"),
            ],
            command_line: Some("quiet quiet".parse().unwrap()),
        },
    );
    let produced = store
        .persist(&group, std::slice::from_ref(&entry), &[])
        .unwrap();
    assert_eq!(store.persist(&group, &[entry], &[]).unwrap(), produced);
    let uki = b"hand-imported UKI bytes";
    write(&work.join("image.efi"), uki);
    let imported = write(
        &work.join("import.toml"),
        format!(
            r#"
version = 1
owner = "{OTHER}"
title = "Independent"
[[entries]]
key = {{ id = "uki", variant = "normal" }}
title = "Other UKI"
targets = ["{target}"]
boot = {{ type = "efi", image = {{ path = "image.efi", digest = "{}" }} }}
"#,
            hash_bytes(uki)
        )
        .as_bytes(),
    );

    let boot = work.join("esp");
    fs::create_dir(&boot).unwrap();
    let config_path = write(
        &boot.join("limine.conf"),
        b"/Manual\nprotocol: linux\npath: boot():/untouched\n",
    );
    let coord = DiskCoordinate::new(false, 1, 1).unwrap();
    let mut resolver = DiskResolver::new();
    for &target in scope.targets() {
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    config: coord,
                    boot: coord,
                },
                [LocalVolume::new(coord, &boot).unwrap()],
            )
            .unwrap();
    }
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let lock = LockedConfig::acquire(&boot, &config_path).unwrap();
    let current = lock.read().unwrap();
    let paths = [produced, imported.clone()];
    let policy = MenuUpdatePolicy::default();
    let plan = plan_manifests(&current, &scope, &paths, &policy).unwrap();
    let narrowed = ValidationScope::Single(target);
    let narrow_context = DeploymentContext {
        scope: &narrowed,
        resolver: &resolver,
    };
    let narrow_options = || ManifestPublication {
        context: narrow_context,
        mode: PublicationMode::Plain,
        minimum_free_bytes: 0,
    };
    assert!(matches!(
        plan.apply(&lock, &current, narrow_options(), &mut NoObserver),
        Err(limine_bootsmith_core::manifest::ManifestError::TargetScope)
    ));
    let narrow_plan = plan_manifests(
        &current,
        &narrowed,
        std::slice::from_ref(&imported),
        &policy,
    )
    .unwrap();
    assert!(matches!(
        narrow_plan.preview(
            &boot,
            &config_path,
            &current,
            ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            }
        ),
        Err(limine_bootsmith_core::manifest::ManifestError::TargetScope)
    ));
    let view = plan.candidate().semantic(target).unwrap();
    let linux = view
        .entries()
        .find(|entry| entry.title() == "Linux")
        .unwrap();
    let initrds = linux
        .initrds()
        .map(|file| file.unwrap().uri().digest().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        initrds,
        [
            hash_bytes(b"early microcode"),
            hash_bytes(b"generated initrd")
        ]
    );
    let bios_view = plan.candidate().semantic(bios).unwrap();
    assert!(
        !bios_view
            .entries()
            .find(|entry| entry.title() == "Other UKI")
            .unwrap()
            .visible()
            .unwrap()
    );

    let plain = || ManifestPublication {
        context,
        mode: PublicationMode::Plain,
        minimum_free_bytes: 0,
    };
    write(&work.join("image.efi"), b"changed after review");
    assert!(
        plan.apply(&lock, &current, plain(), &mut NoObserver)
            .is_err()
    );
    assert_eq!(lock.read().unwrap().to_string(), current.to_string());
    write(&work.join("image.efi"), uki);
    assert!(
        plan.apply(&lock, &current, plain(), &mut NoObserver)
            .unwrap()
            .report
            .config_changed
    );
    let current = lock.read().unwrap();
    let replay = plan_manifests(&current, &scope, &paths, &policy).unwrap();
    let report = replay
        .apply(&lock, &current, plain(), &mut NoObserver)
        .unwrap()
        .report;
    assert!(!report.config_changed);
    assert_eq!(report.reused.len(), 4);
    assert_eq!(lock.read().unwrap().to_string(), current.to_string());

    let removal = store.persist(&group, &[], &[key]).unwrap();
    let plan = plan_manifests(&current, &scope, &[removal], &policy).unwrap();
    let kept = plan.candidate().to_string();
    assert!(!kept.contains("//Linux"));
    assert!(kept.contains("//Other UKI"));
    assert!(kept.contains("/Manual"));

    let forged = fs::read_to_string(&imported)
        .unwrap()
        .replace("image.efi", "../image.efi");
    let rejected = write(&work.join("unsafe.toml"), forged.as_bytes());
    assert!(plan_manifests(&Document::parse("").unwrap(), &scope, &[rejected], &policy).is_err());
}

#[test]
fn manifest_efi_replay_checks_decoded_ukis_and_architecture_without_signing() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    for (machine, gzip, kind) in [(0x8664_u16, true, "uki"), (0xaa64, false, "efi")] {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let boot = work.join("esp");
        fs::create_dir(&boot).unwrap();
        let config_path = write(&boot.join("limine.conf"), b"# current\n");

        let mut pe = vec![0_u8; 512];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&machine.to_le_bytes());
        pe[70..72].copy_from_slice(&1u16.to_le_bytes());
        pe[84..86].copy_from_slice(&112u16.to_le_bytes());
        pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[156] = 10;
        pe[200..206].copy_from_slice(b".linux");
        pe[208..212].copy_from_slice(&4u32.to_le_bytes());
        pe[216..220].copy_from_slice(&4u32.to_le_bytes());
        pe[220..224].copy_from_slice(&256u32.to_le_bytes());
        pe[256..260].copy_from_slice(b"test");
        assert!(EfiImage::parse(&pe).unwrap().is_uki());
        let stored = if gzip {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&pe).unwrap();
            encoder.finish().unwrap()
        } else {
            pe
        };
        write(&work.join("image.bin"), &stored);

        let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let fingerprint = hash_bytes(&stored);
        let manifest = write(
            &work.join("image.toml"),
            format!(r#"
version = 1
owner = "{ARCH}"
title = "Independent"
[[entries]]
key = {{ id = "uki", variant = "normal" }}
title = "UKI"
targets = ["{target}"]
boot = {{ type = "{kind}", image = {{ path = "image.bin", digest = "{fingerprint}", gzip = {gzip} }} }}
"#).as_bytes(),
        );
        let coord = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coord,
                    config: coord,
                },
                [LocalVolume::new(coord, &boot).unwrap()],
            )
            .unwrap();
        if gzip {
            resolver.set_uki_policy(UkiPolicy {
                secure_boot: Some(false),
                ..UkiPolicy::default()
            });
        }
        let lock = LockedConfig::acquire(&boot, &config_path).unwrap();
        let current = lock.read().unwrap();
        let plan =
            plan_manifests(&current, &scope, &[manifest], &MenuUpdatePolicy::default()).unwrap();
        let options = || ManifestPublication {
            context: DeploymentContext {
                scope: &scope,
                resolver: &resolver,
            },
            mode: PublicationMode::Plain,
            minimum_free_bytes: 0,
        };
        if gzip {
            let preview = plan
                .preview_status(&boot, &config_path, &current, options())
                .unwrap();
            assert!(preview.would_change);
            assert!(preview.efi_images[0].uki);
            let applied = plan
                .apply(&lock, &current, options(), &mut NoObserver)
                .unwrap();
            assert!(applied.report.efi_images[0].uki);
            let updated = lock.read().unwrap();
            assert!(updated.to_string().contains("$boot():"));
            assert!(updated.to_string().contains(&fingerprint.to_string()));
            assert_eq!(fs::read(&applied.report.published[0]).unwrap(), stored);
        } else {
            let preview = plan
                .preview_status(&boot, &config_path, &current, options())
                .err()
                .unwrap();
            let apply = plan
                .apply(&lock, &current, options(), &mut NoObserver)
                .err()
                .unwrap();
            for error in [preview, apply] {
                assert!(error.to_string().contains("architecture does not match"));
            }
            assert_eq!(fs::read(&config_path).unwrap(), b"# current\n");
        }
    }
}

#[test]
fn three_kernels_share_microcode_and_count_each_payload_once() {
    use limine_bootsmith_core::manifest::plan_manifests_for_update;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let boot = root.join("esp");
    fs::create_dir(&boot).unwrap();
    let config = write(&boot.join("limine.conf"), b"# active\n");
    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);
    let coord = DiskCoordinate::new(false, 1, 1).unwrap();
    let mut resolver = DiskResolver::new();
    resolver
        .add_target(
            target,
            BootMedium::Disk {
                config: coord,
                boot: coord,
            },
            [LocalVolume::new(coord, &boot).unwrap()],
        )
        .unwrap();
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let microcode = write(&root.join("amd-ucode.img"), &[5; 4096]);
    let group = ManagedGroup::new(ARCH.parse().unwrap(), EntryTitle::new("Test").unwrap()).unwrap();
    let store = ProducerStore::open(&root.join("builds"), ARCH.parse().unwrap()).unwrap();
    let mut entries = Vec::new();
    for (i, name) in ["linux", "linux-lts", "linux-custom"]
        .into_iter()
        .enumerate()
    {
        let kernel = write(&root.join(name), &[i as u8; 2048]);
        let key = KernelKey::new(name.parse().unwrap(), BootVariant::Normal)
            .with_generator("booster")
            .unwrap();
        let first = write(&root.join(format!("{name}.early")), &[10 + i as u8; 512]);
        let built = write(&root.join(format!("{name}.built")), &[20 + i as u8; 1024]);
        entries.push(ProducedEntry::new(
            key,
            EntryTitle::new(name).unwrap(),
            &[target],
            ProducedBoot::LinuxWithInitrds {
                kernel,
                initrds: vec![
                    ProducedInitrd::Early(microcode.clone()),
                    ProducedInitrd::Early(first),
                    ProducedInitrd::Artifact(built),
                ],
                command_line: None,
            },
        ));
    }
    let manifests = [store.persist(&group, &entries, &[]).unwrap()];
    let lock = LockedConfig::acquire(&boot, &config).unwrap();
    let before = lock.read().unwrap();
    let plan = plan_manifests_for_update(
        &lock,
        &before,
        &scope,
        limine_bootsmith_core::manifest::UpdateInputs {
            paths: &manifests,
            discovered: &[],
        },
        &MenuUpdatePolicy::default(),
        &[],
        &[],
    )
    .unwrap();
    let deployed = plan
        .apply(
            &lock,
            &before,
            ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 1,
            },
            &mut NoObserver,
        )
        .unwrap();
    assert_eq!(deployed.report.published.len(), 10);
    assert_eq!(
        fs::read_dir(boot.join("EFI/Bootsmith/shared/amd-ucode"))
            .unwrap()
            .count(),
        1
    );
    let report = storage(&boot, &config, context, &RetentionPolicy::default()).unwrap();
    assert_eq!(report.active, 3 * (2048 + 512 + 1024) + 4096);
    assert_eq!(report.total, 14848);
    assert_eq!(report.shared_files, 1);
    assert_eq!(
        report
            .files
            .iter()
            .find(|f| f.consumers.len() == 3)
            .unwrap()
            .bytes,
        4096
    );
}
