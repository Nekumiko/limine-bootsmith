use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};

use limine_bootsmith_core::deployment::*;
use limine_bootsmith_core::managed::*;
use limine_bootsmith_core::manifest::ManifestPublication;
use limine_bootsmith_system::arch::*;
use limine_config::semantic::*;
use limine_config::{Document, EntryTitle};

const UEFI: BootTarget =
    BootTarget::new(Firmware::Uefi, Architecture::X86_64, Architecture::X86_64);
const BIOS: BootTarget = BootTarget::new(Firmware::Bios, Architecture::X86_64, Architecture::Ia32);
const MACHINE: &str = "1234567890abcdef1234567890abcdef";

fn machine() -> MachineId {
    MACHINE.parse().unwrap()
}
fn group() -> ManagedGroup {
    ManagedGroup::new(machine(), EntryTitle::new("Arch Linux").unwrap()).unwrap()
}
fn document(text: &str) -> Document {
    Document::parse(text).unwrap()
}

struct TestEsp {
    _temp: tempfile::TempDir,
    esp: PathBuf,
    config: PathBuf,
    modules: PathBuf,
}
impl TestEsp {
    fn new() -> Self {
        Self::under(std::env::temp_dir().as_path())
    }

    fn under(parent: &Path) -> Self {
        let temp = tempfile::tempdir_in(parent).unwrap();
        let esp = temp.path().join("esp");
        let modules = temp.path().join("modules");
        fs::create_dir(&esp).unwrap();
        fs::create_dir(&modules).unwrap();
        let config = esp.join("limine.conf");
        fs::write(&config, b"# active config\n").unwrap();
        Self {
            _temp: temp,
            esp,
            config,
            modules,
        }
    }

    fn lock(&self) -> LockedConfig {
        LockedConfig::acquire(&self.esp, &self.config).unwrap()
    }

    fn install(&self, version: &str, pkgbase: &str) {
        let kernel = self.modules.join(version);
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("pkgbase"), format!("{pkgbase}\n")).unwrap();
        fs::write(kernel.join("modules.builtin"), b"kernel/built-in").unwrap();
        fs::write(
            kernel.join("vmlinuz"),
            format!("{pkgbase} vmlinuz version {version}"),
        )
        .unwrap();
    }
}

#[derive(Default)]
struct FakeBuilder {
    built: Vec<(String, BootVariant)>,
    fail: Option<(String, BootVariant)>,
}
impl BuildRunner for FakeBuilder {
    fn build(&mut self, work: &BuildRequest<'_>) -> io::Result<()> {
        self.built.push((work.version.to_owned(), work.variant));
        if self
            .fail
            .as_ref()
            .is_some_and(|(version, variant)| version == work.version && *variant == work.variant)
        {
            return Err(io::Error::other("pretend mkinitcpio failed"));
        }
        let class = match work.output {
            limine_bootsmith_system::arch::BuildOutput::Linux => "initramfs",
            limine_bootsmith_system::arch::BuildOutput::Uki { .. } => "UKI",
            _ => unreachable!(),
        };
        fs::write(
            work.destination,
            format!("{class} {} {}", work.version, work.variant),
        )
    }
}

fn assert_digests(root: &Path, config: &Document) {
    for file in config.semantic(UEFI).unwrap().files() {
        let uri = file.strict().unwrap();
        let uri = uri.uri();
        assert_eq!(
            uri.digest(),
            Some(hash_file(&root.join(uri.path().trim_start_matches('/'))).unwrap())
        );
    }
}

#[test]
fn libalpm_target_parity_between_reference_tools() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    test.install("6.2", "linux-lts");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let input = concat!(
        "usr/lib/modules/6.1/modules.builtin\n",
        "/usr/lib/modules/6.1/pkgbase\n",
        "usr/lib/modules/6.0/modules.builtin\n",
        "linux-lts\n"
    );
    let targets = read_targets(Cursor::new(input), &inventory).unwrap();
    assert_eq!(
        targets.request,
        RebuildRequest::Kernels(BTreeSet::from(["6.1".into(), "6.2".into()]))
    );
    assert_eq!(targets.unavailable, BTreeSet::from(["6.0".into()]));
    for dependency in [
        "mkinitcpio\n",
        "usr/share/mkinitcpio/install/base\n",
        "usr/lib/firmware/ucode\n",
        "usr/lib/modules/6.1/extramodules/legacy.ko\n",
    ] {
        assert_eq!(
            read_targets(Cursor::new(dependency), &inventory)
                .unwrap()
                .request,
            RebuildRequest::All
        );
    }
    assert!(read_targets(Cursor::new("usr/lib/modules/../pkgbase"), &inventory).is_err());
}

#[test]
fn hook_rejects_an_unverified_volume_or_enrolled_pair_before_building() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let mut bound = resolver.clone();
    bound.expect_esp(EspIdentity {
        filesystem_uuid: "1234-ABCD".into(),
        partition_uuid: None,
    });
    let binary = test.esp.join("BOOTX64.EFI");
    fs::write(&binary, image(hash_bytes(b"unrelated config"))).unwrap();
    let producer_directory = test._temp.path().join("producer");
    let mut signer = FakeEnroll;
    for (resolver, mode) in [
        (&bound, PublicationMode::Plain),
        (
            &resolver,
            PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut signer,
            },
        ),
    ] {
        let mut builder = FakeBuilder::default();
        let result = run_update(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: &UpdateOptions::new(group()),
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver,
                    },
                    mode,
                    minimum_free_bytes: 1,
                },
                retention: &RetentionPolicy::new(1, 1),
                producer_directory: &producer_directory,
            },
            &mut builder,
            &mut NoObserver,
        );
        assert!(result.is_err());
        assert!(builder.built.is_empty());
        assert!(!producer_directory.exists());
    }
}

struct NamedRunner(&'static str, FakeBuilder);
impl BuildRunner for NamedRunner {
    fn build(&mut self, work: &BuildRequest<'_>) -> io::Result<()> {
        self.1.build(work)
    }

    fn generator(&self) -> Option<&'static str> {
        Some(self.0)
    }
}

#[test]
fn snapshot_removes_legacy_kernels_and_selects_a_rebuilt_default() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("kernels");
    let retention = RetentionPolicy::new(1, 1);
    let mut options = UpdateOptions::new(group());
    options.track_generator = true;
    fs::write(test.esp.join("windows.efi"), b"Windows EFI fixture").unwrap();
    for (old_default, new_default) in [
        ("Arch Linux/Linux Old", "Arch Linux/linux"),
        ("Windows", "Windows"),
        ("Missing EFI", "Arch Linux/linux"),
        ("Missing firmware entry", "Arch Linux/linux"),
    ] {
        fs::write(
            &test.config,
            format!(
                "timeout: 0\ndefault_entry: {old_default}\n\
                 /+Arch Linux\n#@bootsmith group {MACHINE}\n\
                 //Linux Old\n#@bootsmith entry linux-old\nprotocol: linux\npath: boot():/obsolete\n\
                 //CachyOS Recovery\n#@bootsmith entry cachyos-recovery\nprotocol: linux\npath: boot():/recover\n\
                 //Vendor EFI\n#@bootsmith entry vendor\nprotocol: efi\npath: boot():/vendor.efi\n\
                 /Windows\nprotocol: efi\npath: boot():/windows.efi\n\
                 /Missing EFI\nprotocol: efi\npath: boot():/missing.efi\n\
                 /Missing firmware entry\nprotocol: efi_boot_entry\nentry: Missing\n"
            ),
        )
        .unwrap();
        let lock = test.lock();
        let mut runner = NamedRunner("booster", FakeBuilder::default());
        let result = run_update_generators(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::Snapshot,
                    unavailable: BTreeSet::new(),
                },
                options: &options,
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 1,
                },
                retention: &retention,
                producer_directory: &store,
            },
            &mut [&mut runner],
            &mut NoObserver,
        )
        .unwrap();
        let config = fs::read_to_string(&test.config).unwrap();
        assert!(
            config.contains(&format!("default_entry: {new_default}\n")),
            "{config}"
        );
        assert!(!config.contains("//Linux Old"), "{config}");
        assert!(config.contains("//CachyOS Recovery") && config.contains("//Vendor EFI"));
        if old_default.starts_with("Missing") {
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(old_default))
            );
        }
    }
}

#[test]
fn malformed_snapshot_metadata_is_distinguished_from_io_failures() {
    use limine_bootsmith_system::arch::UpdateError;
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("kernels");
    let options = UpdateOptions::new(group());
    for (machine, kernel) in [("invalid", "linux"), (MACHINE, "??")] {
        fs::write(&test.config, format!(
            "/Arch Linux\n#@bootsmith group {machine}\n//Linux\n#@bootsmith entry {kernel}\nprotocol: linux\npath: boot():/kernel\n"
        )).unwrap();
        let lock = test.lock();
        let mut runner = FakeBuilder::default();
        let result = run_update_generators(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::Snapshot,
                    unavailable: BTreeSet::new(),
                },
                options: &options,
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 1,
                },
                retention: &RetentionPolicy::new(1, 1),
                producer_directory: &store,
            },
            &mut [&mut runner],
            &mut NoObserver,
        );
        assert!(
            matches!(result, Err(UpdateError::InvalidMetadata(_))),
            "{result:?}"
        );
        assert!(runner.built.is_empty());
        assert!(!store.exists());
    }
}

#[test]
fn multiple_generators_require_unambiguous_identities_before_building() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("kernels");
    let retention = RetentionPolicy::new(1, 1);
    let mut options = UpdateOptions::new(group());
    let update = |options: &UpdateOptions, runners: &mut [&mut dyn BuildRunner]| {
        run_update_generators(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options,
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 1,
                },
                retention: &retention,
                producer_directory: &store,
            },
            runners,
            &mut NoObserver,
        )
    };
    let mut unnamed = FakeBuilder::default();
    let mut mkinitcpio = NamedRunner("mkinitcpio", FakeBuilder::default());
    let mut duplicate = NamedRunner("mkinitcpio", FakeBuilder::default());
    let mut booster = NamedRunner("booster", FakeBuilder::default());
    let mut invalid = NamedRunner("not/valid", FakeBuilder::default());
    assert!(
        update(&options, &mut [&mut unnamed, &mut booster])
            .unwrap_err()
            .to_string()
            .contains("needs a generator identity")
    );
    assert!(
        update(&options, &mut [&mut mkinitcpio, &mut duplicate])
            .unwrap_err()
            .to_string()
            .contains("distinct")
    );
    options.track_generator = true;
    assert!(
        update(&options, &mut [&mut unnamed])
            .unwrap_err()
            .to_string()
            .contains("needs a generator identity")
    );
    options.track_generator = false;
    assert!(update(&options, &mut [&mut invalid, &mut booster]).is_err());
    options.menu_update.generator_order = vec!["dracut".into()];
    assert!(update(&options, &mut [&mut mkinitcpio, &mut booster]).is_err());
    assert!(unnamed.built.is_empty());
    assert!(mkinitcpio.1.built.is_empty());
    assert!(duplicate.1.built.is_empty());
    assert!(booster.1.built.is_empty());
    assert!(invalid.1.built.is_empty());
    assert!(!store.exists());
    options.menu_update.generator_order.clear();

    let result = update(&options, &mut [&mut mkinitcpio, &mut booster]).unwrap();
    assert!(result.failures.is_empty());
    let current = lock.read().unwrap().to_string();
    assert!(current.contains("#@bootsmith entry linux/mkinitcpio"));
    assert!(current.contains("#@bootsmith entry linux/booster"));

    fs::write(&test.config, b"# reset fixture\n").unwrap();
    update(&options, &mut [&mut mkinitcpio]).unwrap();
    let legacy = lock.read().unwrap().to_string();
    assert!(
        legacy
            .lines()
            .any(|line| line.trim_end().ends_with("#@bootsmith entry linux"))
    );
    let builds = mkinitcpio.1.built.len();
    assert!(
        update(&options, &mut [&mut mkinitcpio, &mut booster])
            .unwrap_err()
            .to_string()
            .contains("lacks generator metadata")
    );
    assert_eq!(mkinitcpio.1.built.len(), builds);
    assert_eq!(lock.read().unwrap().to_string(), legacy);
}

#[test]
fn per_kernel_generator_changes_keep_titles_defaults_and_complete_builds() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    test.install("6.2", "linux-lts");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let retention = RetentionPolicy::new(1, 1);
    let producer_directory = test._temp.path().join("kernels");
    let mut options = UpdateOptions::new(group());
    options.track_generator = true;
    options.grouped_titles = true;
    options.menu_update.generator_order = vec!["mkinitcpio".into()];
    options
        .menu_update
        .kernel_generator_order
        .insert("linux-lts".parse().unwrap(), vec!["booster".into()]);
    options.menu_update.ordering = ManagedOrder::KernelOrder {
        first: vec![],
        standard: ["linux", "linux-lts"].map(|id| id.parse().unwrap()).into(),
    };
    options.menu_update.default_entry = DefaultPolicy::Select("Arch Linux/linux".parse().unwrap());
    let update = |options: &UpdateOptions, failed_variant, unavailable: bool| {
        let mut mkinitcpio = NamedRunner("mkinitcpio", FakeBuilder::default());
        let mut booster = NamedRunner(
            "booster",
            FakeBuilder {
                fail: failed_variant,
                ..FakeBuilder::default()
            },
        );
        run_update_generators(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: unavailable.then(|| "6.0".to_owned()).into_iter().collect(),
                },
                options,
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 1,
                },
                retention: &retention,
                producer_directory: &producer_directory,
            },
            &mut [&mut mkinitcpio, &mut booster],
            &mut NoObserver,
        )
        .unwrap()
    };
    let titles = || {
        lock.read()
            .unwrap()
            .semantic(UEFI)
            .unwrap()
            .roots()
            .next()
            .unwrap()
            .children()
            .map(|entry| entry.title().to_owned())
            .collect::<Vec<_>>()
    };
    assert!(update(&options, None, false).failures.is_empty());
    assert_eq!(titles(), ["linux", "linux-lts"]);

    options.menu_update.default_entry = DefaultPolicy::Preserve;
    options.menu_update.kernel_generator_order.insert(
        "linux".parse().unwrap(),
        vec!["mkinitcpio".into(), "booster".into()],
    );
    options.fallback = FallbackPolicy::Kernels(["linux".parse().unwrap()].into());
    assert!(update(&options, None, false).failures.is_empty());
    assert_eq!(
        titles(),
        [
            "linux (mkinitcpio)",
            "linux (mkinitcpio, fallback)",
            "linux (Booster)",
            "linux (Booster, fallback)",
            "linux-lts",
        ]
    );
    let both = lock.read().unwrap().to_string();
    assert!(both.contains("default_entry: Arch Linux/linux (mkinitcpio)"));
    assert!(!update(&options, None, false).publication.config_changed);

    options
        .menu_update
        .kernel_generator_order
        .insert("linux".parse().unwrap(), vec!["booster".into()]);
    assert!(!update(&options, None, true).publication.config_changed);
    assert_eq!(
        update(&options, Some(("6.1".into(), BootVariant::Fallback)), false)
            .failures
            .len(),
        1
    );
    assert_eq!(lock.read().unwrap().to_string(), both);
    options.menu_update.default_entry = DefaultPolicy::Select("Arch Linux/linux".parse().unwrap());
    let switched = update(&options, None, false);
    assert!(switched.failures.is_empty());
    assert_eq!(
        switched
            .summary
            .entries
            .iter()
            .filter(|entry| entry.kind == ChangeKind::Removed
                && entry.key.generator() == Some("mkinitcpio"))
            .count(),
        2
    );
    assert_eq!(titles(), ["linux", "linux (fallback)", "linux-lts"]);
}

#[test]
fn install_upgrade_unit_failure_shared_rebuild_and_post_transaction_removal() {
    let test = TestEsp::new();
    test.install("6.1", "linux+debug");
    test.install("6.2", "linux-lts");
    fs::write(test.esp.join("intel-ucode.img"), "early intel microcode").unwrap();
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let retention = RetentionPolicy::new(1, 1);
    let producer_directory = test._temp.path().join("producer");
    let mut options = UpdateOptions::new(group());
    options.fallback = FallbackPolicy::All;
    options.command_line = Some(
        "root=/dev/example quiet quiet option=a option=b option=a mode=\"quoted value\" initrd=\\intel-ucode.img initrd=/intel-ucode.img"
            .parse()
            .unwrap(),
    );
    let mut runner = FakeBuilder::default();

    let targets = read_targets(Cursor::new("usr/lib/modules/6.1/vmlinuz"), &inventory).unwrap();
    let installed = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets: targets.clone(),
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &producer_directory,
            options: &options,
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(runner.built.len(), 2);
    assert!(installed.publication.config_changed);
    let first = lock.read().unwrap();
    assert_digests(&test.esp, &first);
    let view = first.semantic(UEFI).unwrap();
    let linux = view
        .entries()
        .find(|entry| entry.title() == "linux+debug")
        .unwrap();
    let initrds: Vec<_> = linux
        .initrds()
        .map(|file| file.unwrap().uri().path().to_owned())
        .collect();
    assert_eq!(
        fs::read(test.esp.join(initrds[0].trim_start_matches('/'))).unwrap(),
        b"early intel microcode"
    );
    assert!(initrds[1].contains("/initramfs/"));
    assert_eq!(
        linux.command_line().unwrap().unwrap().value,
        "root=/dev/example quiet quiet option=a option=b option=a mode=\"quoted value\""
    );
    let replay = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets,
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &producer_directory,
            options: &options,
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert!(!replay.publication.config_changed);
    assert!(replay.publication.published.is_empty());
    assert_eq!(first.to_string(), lock.read().unwrap().to_string());

    let recorded = record_removals(
        &lock,
        machine(),
        Cursor::new("usr/lib/modules/6.1/pkgbase\n"),
        &inventory,
    )
    .unwrap();
    assert!(recorded.contains(&"linux+debug".parse().unwrap()));
    fs::remove_dir_all(test.modules.join("6.1")).unwrap();
    test.install("6.3", "linux+debug");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let targets = read_targets(Cursor::new("mkinitcpio\n"), &inventory).unwrap();
    runner.fail = Some(("6.3".into(), BootVariant::Fallback));
    let partial = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets: targets.clone(),
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &producer_directory,
            options: &options,
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(partial.failures.len(), 1);
    assert_eq!(partial.failures[0].version, "6.3");
    assert!(
        partial
            .retained_removals
            .contains(&"linux+debug".parse().unwrap())
    );
    let updated = lock.read().unwrap();
    assert_digests(&test.esp, &updated);
    let first_view = first.semantic(UEFI).unwrap();
    let new_view = updated.semantic(UEFI).unwrap();
    let old_kernel = first_view
        .entries()
        .find(|entry| entry.title() == "linux+debug")
        .unwrap()
        .kernel()
        .unwrap()
        .unwrap();
    let new_kernel = new_view
        .entries()
        .find(|entry| entry.title() == "linux+debug")
        .unwrap()
        .kernel()
        .unwrap()
        .unwrap();
    assert_eq!(old_kernel.value.uri(), new_kernel.value.uri());
    assert_eq!(
        updated.to_string().matches("comment: Linux 6.1\n").count(),
        2
    );
    assert!(!updated.to_string().contains("comment: Linux 6.3"));
    assert!(new_view.entries().any(|entry| entry.title() == "linux-lts"));

    // The failed kernel's normal and fallback outputs now succeed together.
    runner.fail = None;
    options.output = KernelOutput::Uki(UkiOptions::default());
    let upgrade = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets,
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &producer_directory,
            options: &options,
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert!(upgrade.failures.is_empty());
    assert!(
        !upgrade
            .publication
            .retention
            .unwrap()
            .assets
            .retained
            .is_empty()
    );
    let updated = lock.read().unwrap();
    assert_eq!(
        updated
            .to_string()
            .matches("comment: Linux 6.3 · UKI\n")
            .count(),
        2
    );
    assert!(!updated.to_string().contains("comment: Linux 6.1"));
    assert_digests(&test.esp, &updated);
    assert_digests(&test.esp, &lock.read_rollback().unwrap().unwrap());
    assert_eq!(
        updated
            .semantic(UEFI)
            .unwrap()
            .entries()
            .filter(|entry| entry.kind() == EntryKind::EfiChainload)
            .count(),
        4
    );

    fs::remove_dir_all(test.modules.join("6.3")).unwrap();
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let targets = read_targets(Cursor::new(""), &inventory).unwrap();
    let removed = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets,
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &producer_directory,
            options: &options,
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert!(removed.retained_removals.is_empty());
    let updated = lock.read().unwrap();
    assert!(
        updated
            .semantic(UEFI)
            .unwrap()
            .entries()
            .all(|entry| !entry.title().starts_with("linux+debug"))
    );
    assert_digests(&test.esp, &lock.read_rollback().unwrap().unwrap());
}

fn disk(root: &Path, targets: &[BootTarget]) -> DiskResolver {
    let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
    let volume = LocalVolume::new(coordinate, root).unwrap();
    let mut resolver = DiskResolver::new();
    for &target in targets {
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    config: coordinate,
                    boot: coordinate,
                },
                [volume.clone()],
            )
            .unwrap();
    }
    resolver
}

fn image(digest: Blake2bDigest) -> String {
    format!("EFI data++CONFIG_B2SUM_SIGNATURE++{digest}signed")
}

struct FakeEnroll;
impl EnrollmentRunner for FakeEnroll {
    fn prepare(&mut self, path: &Path, digest: Blake2bDigest) -> io::Result<()> {
        fs::write(path, image(digest))
    }
}

#[test]
fn a_shared_uki_rebuild_never_replaces_the_only_bios_kernel() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let resolver = disk(&test.esp, scope.targets());
    let retention = RetentionPolicy::new(1, 1);
    let producer_directory = test._temp.path().join("producer");
    let lock = test.lock();
    let options = UpdateOptions::new(group());
    let mut runner = FakeBuilder::default();
    let request = |options, scope, resolver| UpdateRequest {
        inventory: &inventory,
        options,
        retention: &retention,
        producer_directory: &producer_directory,
        targets: read_targets(Cursor::new("usr/lib/modules/6.1/vmlinuz"), &inventory).unwrap(),
        deployment: ManifestPublication {
            context: DeploymentContext { scope, resolver },
            mode: PublicationMode::Plain,
            minimum_free_bytes: 0,
        },
    };
    run_update(
        &lock,
        request(&options, &scope, &resolver),
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    let before = lock.read().unwrap();
    let bios = before.semantic(BIOS).unwrap();
    assert_eq!(
        bios.visible_rows()
            .filter_map(Result::ok)
            .filter(|entry| entry.kind() == EntryKind::Linux)
            .count(),
        1
    );
    let built = runner.built.len();
    let mut uki = options.clone();
    uki.output = KernelOutput::Uki(UkiOptions::default());
    assert!(matches!(
        run_update(
            &lock,
            request(&uki, &scope, &resolver),
            &mut runner,
            &mut NoObserver
        ),
        Err(UpdateError::UkiOnBios)
    ));
    assert_eq!(runner.built.len(), built);
    assert_eq!(before.to_string(), lock.read().unwrap().to_string());
    assert_digests(&test.esp, &before);

    // Independent UEFI-only deployment permits the same UKI build.
    let uefi = ValidationScope::Single(UEFI);
    run_update(
        &lock,
        request(&uki, &uefi, &resolver),
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert!(
        lock.read()
            .unwrap()
            .semantic(UEFI)
            .unwrap()
            .entries()
            .any(|entry| entry.kind() == EntryKind::EfiChainload)
    );
}

#[test]
fn shipped_hooks_preserve_stock_operation_target_matrix() {
    fn matrix(source: &str) -> BTreeSet<(String, String, String)> {
        let mut matrix = BTreeSet::new();
        for section in source.split("[Trigger]").skip(1) {
            let section = section.split("[Action]").next().unwrap();
            let kind = section
                .lines()
                .find_map(|line| line.strip_prefix("Type = "))
                .unwrap();
            let operations: Vec<_> = section
                .lines()
                .filter_map(|line| line.strip_prefix("Operation = "))
                .collect();
            for target in section
                .lines()
                .filter_map(|line| line.strip_prefix("Target = "))
            {
                for operation in &operations {
                    matrix.insert((kind.into(), (*operation).into(), target.into()));
                }
            }
        }
        matrix
    }

    let stock = include_str!("fixtures/mkinitcpio-42.2-install.hook");
    let shipped = include_str!("../../../packaging/arch/90-mkinitcpio-install.hook");
    assert!(matrix(stock).is_subset(&matrix(shipped)));
    assert!(shipped.lines().any(|line| line == "NeedsTargets"));
    let pre = include_str!("../../../packaging/arch/60-limine-bootsmith-record-removals.hook");
    let post = include_str!("../../../packaging/arch/95-limine-bootsmith-reconcile-removals.hook");
    assert_eq!(matrix(pre), matrix(post));
    assert!(pre.contains("When = PreTransaction") && pre.contains("NeedsTargets"));
    assert!(post.contains("When = PostTransaction"));
    assert!(post.contains("limine-bootsmith-hook update-menu"));
    let refresh = include_str!("../../../packaging/arch/96-limine-bootsmith-refresh.hook");
    let refresh_targets = matrix(refresh);
    assert!(!refresh_targets.contains(&(
        "Package".into(),
        "Install".into(),
        "limine-bootsmith".into()
    )));
    assert!(refresh_targets.contains(&(
        "Package".into(),
        "Install".into(),
        "limine-bootsmith-hooks".into()
    )));
    assert!(refresh.contains("limine-bootsmith-hook refresh-packages"));
    assert!(refresh.lines().any(|line| line == "NeedsTargets"));
}

#[test]
fn menu_only_update_skips_initrd_setup_even_with_an_installed_kernel() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let text = "/Linux\nprotocol: linux\npath: boot():/vmlinuz\n";
    fs::write(&test.config, text).unwrap();
    fs::write(test.esp.join("vmlinuz"), b"kernel").unwrap();
    let lock = test.lock();
    let menu = lock.read().unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    assert_eq!(inventory.kernels().count(), 1);
    let result = run_update_with_build_inputs(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets: UpdateTargets {
                request: RebuildRequest::Kernels(BTreeSet::new()),
                unavailable: BTreeSet::new(),
            },
            options: &UpdateOptions::new(group()),
            deployment: ManifestPublication {
                context,
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &RetentionPolicy::default(),
            producer_directory: &test._temp.path().join("producer"),
        },
        &mut [&mut FakeBuilder::default()],
        &mut NoObserver,
        PreparedUpdate {
            reserved: &[],
            menu: &menu,
            baseline: ObservedConfig {
                bytes: Some(text.as_bytes()),
                save_original: false,
                retain_previous: true,
            },
            fresh: false,
        },
        |_| panic!("a menu-only update must not resolve build inputs"),
        |menu, _| {
            Ok(UpdateCandidate {
                dependencies: Default::default(),
                damage: Vec::new(),
                menu: menu.clone(),
                assets: Vec::new(),
                warnings: Vec::new(),
            })
        },
    )
    .unwrap();
    assert_eq!(result.built, 0);
    assert_eq!(fs::read_to_string(&test.config).unwrap(), text);
}

#[test]
fn post_commit_cleanup_failure_keeps_the_publication_and_rollback() {
    for fail_queue in [false, true] {
        let test = TestEsp::new();
        test.install("6.1", "linux");
        let before = fs::read(&test.config).unwrap();
        let lock = test.lock();
        let inventory = KernelInventory::discover(&test.modules).unwrap();
        let scope = ValidationScope::Single(UEFI);
        let resolver = disk(&test.esp, scope.targets());
        let mut retention = RetentionPolicy::new(1, 1);
        let key = format!("removals-{}", machine());
        let queue = test
            .esp
            .join("EFI/Bootsmith/.state/root/machines")
            .join(&key);
        if fail_queue {
            lock.write_state(&key, Some(b"linux-old\n")).unwrap();
        } else {
            retention
                .additional_configs
                .push(test.esp.join("missing.conf"));
        }
        let mut obstructed = false;
        let result = run_update(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: &UpdateOptions::new(group()),
                deployment: ManifestPublication {
                    context: DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 0,
                },
                retention: &retention,
                producer_directory: &test._temp.path().join("producer"),
            },
            &mut FakeBuilder::default(),
            &mut |step, _: &Path| {
                if fail_queue && !obstructed && step == PublishStep::ConfigSynced {
                    fs::rename(&queue, queue.with_extension("before"))?;
                    fs::create_dir(&queue)?;
                    obstructed = true;
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(result.publication.config_changed);
        assert!(result.failures.is_empty());
        assert_eq!(
            fs::read(result.publication.rollback_config.unwrap()).unwrap(),
            before
        );
        assert!(fs::read_to_string(&test.config).unwrap().contains("/linux"));
        assert_eq!(result.cleanup_failures.len(), 1);
        assert_eq!(
            result.cleanup_failures[0].step(),
            if fail_queue {
                "removal_queue"
            } else {
                "retention"
            }
        );
        assert_eq!(
            result
                .retained_removals
                .contains(&"linux-old".parse().unwrap()),
            fail_queue
        );
    }
}

#[test]
fn mixed_cpu_rebuild_fails_before_building_or_staging() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::shared([UEFI, "UEFI/aarch64/aarch64".parse().unwrap()]).unwrap();
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("producer");
    let mut runner = FakeBuilder::default();
    let result = run_update(
        &test.lock(),
        UpdateRequest {
            inventory: &inventory,
            targets: UpdateTargets {
                request: RebuildRequest::All,
                unavailable: BTreeSet::new(),
            },
            options: &UpdateOptions::new(group()),
            deployment: ManifestPublication {
                context: DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                },
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &RetentionPolicy::new(1, 1),
            producer_directory: &store,
        },
        &mut runner,
        &mut NoObserver,
    );
    assert!(matches!(result, Err(UpdateError::MixedRebuildCpu)));
    assert!(runner.built.is_empty());
    assert!(!store.exists());
    assert_eq!(fs::read(&test.config).unwrap(), b"# active config\n");
}

#[test]
fn downstream_generator_identity_survives_manifests_and_menu_updates() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let lock = test.lock();
    let mut options = UpdateOptions::new(group());
    options.track_generator = true;
    let mut runner = NamedRunner("vendor-initrd", FakeBuilder::default());
    let result = run_update(
        &lock,
        UpdateRequest {
            inventory: &inventory,
            targets: UpdateTargets {
                request: RebuildRequest::All,
                unavailable: BTreeSet::new(),
            },
            options: &options,
            deployment: ManifestPublication {
                context: DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                },
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &RetentionPolicy::new(1, 1),
            producer_directory: &test._temp.path().join("producer"),
        },
        &mut runner,
        &mut NoObserver,
    )
    .unwrap();
    assert!(result.publication.config_changed);
    let active = lock.read().unwrap().semantic(UEFI).unwrap();
    let generated = active
        .entries()
        .find_map(|entry| EntryMetadata::read(entry).unwrap().kernel)
        .unwrap();
    assert_eq!(generated.generator(), Some("vendor-initrd"));
    assert_eq!(generated.menu_id(), "linux.vendor-initrd");
}

#[test]
fn fresh_menu_replaces_an_unreadable_config_only_after_all_kernels_build() {
    use limine_bootsmith_core::deployment::ObservedConfig;
    use limine_bootsmith_system::arch::{PreparedUpdate, UpdateCandidate, run_update_with_config};
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let raw = b"bad config\xff\n";
    fs::write(&test.config, raw).unwrap();
    let lock = test.lock();
    let empty = document("");
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let options = UpdateOptions::new(group());
    let retention = RetentionPolicy::default();
    let store = test._temp.path().join("producer");
    let build = |runner: &mut FakeBuilder| {
        run_update_with_config(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: Default::default(),
                },
                options: &options,
                deployment: ManifestPublication {
                    context,
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 0,
                },
                retention: &retention,
                producer_directory: &store,
            },
            &mut [runner],
            &mut NoObserver,
            PreparedUpdate {
                reserved: &[],
                menu: &empty,
                baseline: ObservedConfig {
                    bytes: Some(raw),
                    save_original: true,
                    retain_previous: false,
                },
                fresh: true,
            },
            |menu, _| {
                Ok(UpdateCandidate {
                    dependencies: Default::default(),
                    damage: Vec::new(),
                    menu: menu.clone(),
                    assets: Vec::new(),
                    warnings: Vec::new(),
                })
            },
        )
    };
    let mut failed = FakeBuilder {
        fail: Some(("6.1".into(), BootVariant::Normal)),
        ..FakeBuilder::default()
    };
    assert!(build(&mut failed).is_err());
    assert_eq!(fs::read(&test.config).unwrap(), raw);
    assert!(
        !test
            .esp
            .join("EFI/Bootsmith/.state/root/before-repair.conf")
            .exists()
    );

    let result = build(&mut FakeBuilder::default()).unwrap();
    assert!(result.publication.config_changed);
    assert!(result.summary.implicit_default_changed.is_empty());
    assert_digests(&test.esp, &lock.read().unwrap());
    assert_eq!(
        fs::read(
            test.esp
                .join("EFI/Bootsmith/.state/root/before-repair.conf")
        )
        .unwrap(),
        raw
    );
    assert!(
        lock.backup_configs(&PublicationMode::Plain)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn first_hooks_transaction_defers_early_work_and_retries_after_failure() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let script = include_str!("../../../packaging/arch/limine-bootsmith-hook")
        .replace("/var/lib/limine-bootsmith/first-install", "pending")
        .replace("/usr/bin/limine-bootsmith", "bash mock");
    fs::write(
        dir.path().join("mock"),
        "echo \"$@\" >> calls\nexit \"$status\"",
    )
    .unwrap();
    fs::write(dir.path().join("pending"), "defer\n").unwrap();
    let run = |phase: &str, status: &str, targets: &str| {
        Command::new("bash")
            .current_dir(dir.path())
            .env("status", status)
            .args([
                "-c",
                &format!("{{ {script}\n}} <<< $'{targets}'"),
                "wrapper",
                phase,
            ])
            .output()
            .unwrap()
    };
    for early in ["rebuild", "update-menu"] {
        assert!(
            run(early, "0", "usr/lib/modules/6.1/vmlinuz")
                .status
                .success()
        );
    }
    assert!(!dir.path().join("calls").exists());
    let failed = run(
        "refresh-packages",
        "1",
        "limine\nlimine-bootsmith-hooks\ncachyos-recovery",
    );
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("Retry"));
    assert!(dir.path().join("pending").exists());
    assert!(
        !run("rebuild", "1", "usr/lib/modules/6.2/vmlinuz")
            .status
            .success()
    );
    assert!(
        run("capture-removals", "0", "usr/lib/modules/6.1/vmlinuz")
            .status
            .success()
    );
    assert!(
        run("update-menu", "0", "usr/lib/modules/6.1/vmlinuz")
            .status
            .success()
    );
    assert!(!dir.path().join("pending").exists());
    for input in ["", "  "] {
        let missing = run("refresh-packages", "0", input);
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("update"));
    }
    assert!(run("refresh-packages", "0", "limine").status.success());
    assert_eq!(
        fs::read_to_string(dir.path().join("calls")).unwrap(),
        "hook bootstrap\nhook bootstrap\nhook capture-removals\nhook bootstrap\nhook update-menu\n"
    );
}

#[test]
fn only_deletion_denials_are_advisory_after_publication() {
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let lock = test.lock();
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let policy = RetentionPolicy::new(1, 1);
    let store = test._temp.path().join("producer");
    let run = |blocked| {
        run_update(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: Default::default(),
                },
                options: &UpdateOptions::new(group()),
                deployment: ManifestPublication {
                    context,
                    mode: PublicationMode::Plain,
                    minimum_free_bytes: 0,
                },
                retention: &policy,
                producer_directory: &store,
            },
            &mut FakeBuilder::default(),
            &mut |step, path: &Path| {
                if step == blocked {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("denied {}", path.display()),
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap()
    };
    let first = run(PublishStep::BeforeDeletion);
    assert!(first.cleanup_failures.is_empty());
    let linux = test.modules.join("6.1/vmlinuz");
    fs::write(&linux, b"updated kernel").unwrap();
    let second = run(PublishStep::BeforeDeletion);
    assert!(second.publication.config_changed);
    assert!(second.cleanup_failures.is_empty());
    assert!(
        second
            .warnings
            .iter()
            .any(|w| w
                .contains("Retry cleanup with the same deployment settings and output directory")),
        "{:?}",
        second.warnings
    );
    assert_digests(&test.esp, &lock.read().unwrap());
    let explicit = lock.prune(context, &policy, false, &mut |step, _: &Path| {
        if step == PublishStep::BeforeDeletion {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    });
    assert!(matches!(
        explicit,
        Err(PublishError::DeferredDeletion { .. })
    ));
    let failed_sync = run(PublishStep::CleanupSynced);
    assert!(matches!(
        failed_sync.cleanup_failures.as_slice(),
        [UpdateCleanupFailure::Retention(PublishError::Step {
            step: PublishStep::CleanupSynced,
            ..
        })]
    ));
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
}

#[test]
fn hook_reserves_early_initrds_against_disk_and_staged_settings_files() {
    use limine_bootsmith_core::manifest::ProducedInitrd;
    for prepared in [false, true] {
        let test = TestEsp::new();
        test.install("6.1", "linux");
        let inventory = KernelInventory::discover(&test.modules).unwrap();
        let lock = test.lock();
        let scope = ValidationScope::Single(UEFI);
        let resolver = disk(&test.esp, scope.targets());
        // Both contents have the BLAKE2b-512 prefix db0202df.
        let settings = test.modules.join("settings.img");
        let early = test.modules.join("early.img");
        fs::write(&settings, "29544").unwrap();
        fs::write(&early, "101170").unwrap();
        let asset = lock
            .resolve_asset_collision(
                StagedArtifact::configured(&settings, &settings, ConfiguredAssetRole::Initrd, None)
                    .unwrap(),
            )
            .unwrap();
        let short = test.esp.join(asset.relative_path());
        let mut options = UpdateOptions::new(group());
        options.configured_early_initrds.push((
            early.clone(),
            ProducedInitrd::Configured {
                path: early.clone(),
                origin: early,
            },
        ));
        let retention = RetentionPolicy::new(1, 1);
        let store = test._temp.path().join("producer");
        let request = UpdateRequest {
            inventory: &inventory,
            targets: UpdateTargets {
                request: RebuildRequest::All,
                unavailable: BTreeSet::new(),
            },
            options: &options,
            deployment: ManifestPublication {
                context: DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                },
                mode: PublicationMode::Plain,
                minimum_free_bytes: 0,
            },
            retention: &retention,
            producer_directory: &store,
        };
        let mut builder = FakeBuilder::default();
        if prepared {
            let menu = lock.read().unwrap();
            let text = menu.to_string();
            run_update_with_config(
                &lock,
                request,
                &mut [&mut builder],
                &mut NoObserver,
                PreparedUpdate {
                    reserved: std::slice::from_ref(&asset),
                    menu: &menu,
                    baseline: ObservedConfig {
                        bytes: Some(text.as_bytes()),
                        save_original: false,
                        retain_previous: true,
                    },
                    fresh: false,
                },
                |menu, _| {
                    Ok(UpdateCandidate {
                        dependencies: Default::default(),
                        damage: Vec::new(),
                        menu: menu.clone(),
                        assets: vec![asset.clone()],
                        warnings: vec![],
                    })
                },
            )
            .unwrap();
        } else {
            fs::create_dir_all(short.parent().unwrap()).unwrap();
            fs::copy(settings, &short).unwrap();
            run_update(&lock, request, &mut builder, &mut NoObserver).unwrap();
        }
        let menu = lock.read().unwrap();
        assert_digests(&test.esp, &menu);
        assert!(
            menu.to_string().contains("-db0202df") && !menu.to_string().contains("-db0202df.img")
        );
        assert_eq!(fs::read(short).unwrap(), b"29544");
    }
}

#[test]
fn incomplete_inventory_defers_removals_and_rejects_complete_menu_operations() {
    use std::os::unix::fs::symlink;
    let test = TestEsp::new();
    test.install("6.1", "linux");
    test.install("6.2", "linux-old");
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("producer");
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let run = |inventory: &KernelInventory, request, mode, runner: &mut FakeBuilder| {
        run_update(
            &lock,
            UpdateRequest {
                inventory,
                targets: UpdateTargets {
                    request,
                    unavailable: BTreeSet::new(),
                },
                options: &UpdateOptions::new(group()),
                deployment: ManifestPublication {
                    context,
                    mode,
                    minimum_free_bytes: 1,
                },
                retention: &RetentionPolicy::new(1, 1),
                producer_directory: &store,
            },
            runner,
            &mut NoObserver,
        )
    };
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    run(
        &inventory,
        RebuildRequest::All,
        PublicationMode::Plain,
        &mut FakeBuilder::default(),
    )
    .unwrap();
    let original = fs::read(&test.config).unwrap();
    record_removals(
        &lock,
        machine(),
        Cursor::new("usr/lib/modules/6.2/pkgbase"),
        &inventory,
    )
    .unwrap();
    fs::remove_dir_all(test.modules.join("6.2")).unwrap();
    test.install("6.3", "linux-zen");
    let broken = test.modules.join("6.3/modules.builtin");
    fs::remove_file(&broken).unwrap();
    symlink("modules.builtin", &broken).unwrap();
    let partial = KernelInventory::discover(&test.modules).unwrap();
    // A broken payload does not prevent capturing an established identity.
    let captured = record_removals(
        &lock,
        machine(),
        Cursor::new("usr/lib/modules/6.3/pkgbase"),
        &partial,
    )
    .unwrap();
    assert!(captured.contains(&"linux-zen".parse().unwrap()));
    let mut runner = FakeBuilder::default();
    let binary = test.esp.join("loader.efi");
    let install = PublicationMode::Install(Installation {
        replacement: None,
        source: &binary,
        binary: &binary,
        runner: None,
    });
    for (request, mode) in [
        (RebuildRequest::All, install),
        (RebuildRequest::Snapshot, PublicationMode::Plain),
    ] {
        assert!(matches!(
            run(&partial, request, mode, &mut runner),
            Err(UpdateError::IncompleteInventory(_))
        ));
        assert!(runner.built.is_empty());
        assert_eq!(fs::read(&test.config).unwrap(), original);
    }
    let report = run(
        &partial,
        RebuildRequest::All,
        PublicationMode::Plain,
        &mut runner,
    )
    .unwrap();
    assert_eq!(report.built, 1);
    assert_eq!(report.discovery_issues.len(), 1);
    assert!(
        report
            .retained_removals
            .contains(&"linux-zen".parse().unwrap())
    );
    assert!(
        report
            .retained_removals
            .contains(&"linux-old".parse().unwrap())
    );
    assert!(lock.read().unwrap().to_string().contains("linux-old"));
    fs::remove_file(&broken).unwrap();
    fs::remove_dir_all(test.modules.join("6.3")).unwrap();
    let repaired = KernelInventory::discover(&test.modules).unwrap();
    let report = run(
        &repaired,
        RebuildRequest::All,
        PublicationMode::Plain,
        &mut runner,
    )
    .unwrap();
    assert!(report.retained_removals.is_empty());
    assert!(!lock.read().unwrap().to_string().contains("linux-old"));
}

#[test]
fn removal_capture_only_requires_requested_identities() {
    use std::os::unix::fs::symlink;
    let test = TestEsp::new();
    let lock = test.lock();
    test.install("6.1", "linux");
    test.install("6.2", "linux-lts");
    let broken = test.modules.join("6.2/pkgbase");
    fs::remove_file(&broken).unwrap();
    symlink("pkgbase", &broken).unwrap();
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let capture = |input: &str| record_removals(&lock, machine(), Cursor::new(input), &inventory);
    assert_eq!(
        capture("usr/lib/modules/6.1/vmlinuz").unwrap(),
        BTreeSet::from(["linux".parse().unwrap()])
    );
    let error = capture("usr/lib/modules/6.2/vmlinuz").unwrap_err();
    assert!(error.to_string().contains("6.2/pkgbase"), "{error}");
    assert_eq!(
        capture("linux").unwrap(),
        BTreeSet::from(["linux".parse().unwrap()])
    );
}
