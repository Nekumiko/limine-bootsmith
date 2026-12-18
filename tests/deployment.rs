use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use limine_bootsmith::arch::*;
use limine_bootsmith::config::semantic::*;
use limine_bootsmith::config::{Document, EntryTitle};
use limine_bootsmith::deployment::*;
use limine_bootsmith::managed::*;
use limine_bootsmith::manifest::ManifestPublication;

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
fn key() -> KernelKey {
    KernelKey::new("linux".parse().unwrap(), BootVariant::Normal)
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
            limine_bootsmith::arch::BuildOutput::Linux => "initramfs",
            limine_bootsmith::arch::BuildOutput::Uki { .. } => "UKI",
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
        let result = run_hook(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: &HookOptions::new(group()),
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
    let mut options = HookOptions::new(group());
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
        let result = run_hook_generators(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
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
    use limine_bootsmith::arch::HookError;
    let test = TestEsp::new();
    test.install("6.1", "linux");
    let inventory = KernelInventory::discover(&test.modules).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let store = test._temp.path().join("kernels");
    let options = HookOptions::new(group());
    for (machine, kernel) in [("invalid", "linux"), (MACHINE, "??")] {
        fs::write(&test.config, format!(
            "/Arch Linux\n#@bootsmith group {machine}\n//Linux\n#@bootsmith entry {kernel}\nprotocol: linux\npath: boot():/kernel\n"
        )).unwrap();
        let lock = test.lock();
        let mut runner = FakeBuilder::default();
        let result = run_hook_generators(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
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
            matches!(result, Err(HookError::InvalidMetadata(_))),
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
    let mut options = HookOptions::new(group());
    let update = |options: &HookOptions, runners: &mut [&mut dyn BuildRunner]| {
        run_hook_generators(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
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
    let mut options = HookOptions::new(group());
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
    let update = |options: &HookOptions, failed_variant, unavailable: bool| {
        let mut mkinitcpio = NamedRunner("mkinitcpio", FakeBuilder::default());
        let mut booster = NamedRunner(
            "booster",
            FakeBuilder {
                fail: failed_variant,
                ..FakeBuilder::default()
            },
        );
        run_hook_generators(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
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
    let mut options = HookOptions::new(group());
    options.fallback = FallbackPolicy::All;
    options.command_line = Some(
        "root=/dev/example quiet quiet option=a option=b option=a mode=\"quoted value\" initrd=\\intel-ucode.img initrd=/intel-ucode.img"
            .parse()
            .unwrap(),
    );
    let mut runner = FakeBuilder::default();

    let targets = read_targets(Cursor::new("usr/lib/modules/6.1/vmlinuz"), &inventory).unwrap();
    let installed = run_hook(
        &lock,
        HookRequest {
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
    let replay = run_hook(
        &lock,
        HookRequest {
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
    let partial = run_hook(
        &lock,
        HookRequest {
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
    let upgrade = run_hook(
        &lock,
        HookRequest {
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
    let removed = run_hook(
        &lock,
        HookRequest {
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

fn asset_and_config(test: &TestEsp, content: &[u8]) -> (StagedArtifact, Document) {
    let source = test.modules.join(format!("staged-{}", hash_bytes(content)));
    fs::write(&source, content).unwrap();
    let asset = StagedArtifact::from_file(&source, machine(), &key(), AssetKind::Kernel).unwrap();
    let config = document(&format!(
        "/Linux\nprotocol: linux\npath: {}\n",
        asset.uri().unwrap()
    ));
    (asset, config)
}

fn publication_retry(test: &TestEsp) {
    let lock = test.lock();
    let (old_asset, old_config) = asset_and_config(test, b"old kernel bytes");
    let (new_asset, new_config) = asset_and_config(test, b"new kernel bytes");
    let initial = lock.read().unwrap();
    lock.publish(
        &initial,
        &old_config,
        std::slice::from_ref(&old_asset),
        &mut NoObserver,
    )
    .unwrap();
    let old_path = test.esp.join(old_asset.relative_path());
    let new_path = test.esp.join(new_asset.relative_path());

    let mut old_barriers = Vec::new();
    let fail = lock.publish(
        &old_config,
        &new_config,
        std::slice::from_ref(&new_asset),
        &mut |step, path: &Path| {
            if fs::read_to_string(&test.config).unwrap() == old_config.to_string() {
                assert_eq!(fs::read(&old_path).unwrap(), b"old kernel bytes");
            } else {
                assert_eq!(hash_file(&new_path).unwrap(), new_asset.digest());
            }
            old_barriers.push((step, path.to_path_buf()));
            if step == PublishStep::ConfigStaged {
                return Err(io::Error::other("simulated power loss"));
            }
            Ok(())
        },
    );
    assert!(fail.is_err());
    assert_eq!(lock.read().unwrap().to_string(), old_config.to_string());
    assert!(new_path.is_file());
    assert!(old_path.is_file());
    let stage = |wanted| {
        old_barriers
            .iter()
            .position(|(step, _)| *step == wanted)
            .unwrap()
    };
    assert!(stage(PublishStep::ArtifactStaged) < stage(PublishStep::ArtifactNamed));
    let synced = stage(PublishStep::ArtifactSynced);
    assert!(stage(PublishStep::ArtifactNamed) < synced);
    assert_eq!(
        old_barriers[synced + 1],
        (
            PublishStep::DirectorySynced,
            new_path.parent().unwrap().to_path_buf()
        )
    );
    assert!(synced + 1 < stage(PublishStep::RollbackSynced));
    assert!(stage(PublishStep::RollbackSynced) < stage(PublishStep::ConfigStaged));

    let retried = lock
        .publish(
            &lock.read().unwrap(),
            &new_config,
            &[new_asset],
            &mut NoObserver,
        )
        .unwrap();
    assert!(retried.config_changed);
    assert_eq!(retried.reused, [new_path]);
    assert_digests(&test.esp, &lock.read().unwrap());
    assert_digests(&test.esp, &lock.read_rollback().unwrap().unwrap());
}

#[test]
fn publication_retries_reuse_verified_files_and_keep_rollback_artifacts() {
    publication_retry(&TestEsp::new());
}

#[test]
#[ignore = "requires an explicitly supplied disposable mounted VFAT image"]
fn fat_image_publication() {
    let path = PathBuf::from(
        std::env::var_os("BOOTSMITH_TEST_FAT_MOUNT").expect("mount a disposable FAT image"),
    );
    let mounts = fs::read_to_string("/proc/mounts").unwrap();
    let mount = path.canonicalize().unwrap();
    assert!(
        mounts.lines().any(|line| {
            let mut fields = line.split_whitespace().skip(1);
            fields.next().is_some_and(|path| Path::new(path) == mount)
                && fields.next() == Some("vfat")
        }),
        "the test directory must be a mounted VFAT volume"
    );
    let test = TestEsp::under(&path);
    for (name, alias) in [("EFI/Custom", "EFI/custom"), ("EFI/limine", "efi/LIMINE")] {
        let dir = test.esp.join(name);
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("limine.conf");
        fs::write(&config, "# active\n").unwrap();
        let lock = LockedConfig::acquire(&test.esp, &config).unwrap();
        let (asset, menu) = asset_and_config(&test, name.as_bytes());
        lock.publish(
            &lock.read().unwrap(),
            &menu,
            std::slice::from_ref(&asset),
            &mut NoObserver,
        )
        .unwrap();
        drop(lock);
        let alias = test.esp.join(alias).join("limine.conf");
        let lock = LockedConfig::acquire(&test.esp, &alias).unwrap();
        assert_eq!(
            lock.resolve_asset_collision(asset.clone())
                .unwrap()
                .relative_path(),
            asset.relative_path()
        );
        fs::write(
            layout::state(&test.esp, &dir).join(layout::JOURNAL),
            "pending",
        )
        .unwrap();
        assert!(matches!(
            require_no_pending_enrollment(Some(&test.esp), &alias),
            Err(PublishError::PendingEnrollment)
        ));
    }
    publication_retry(&TestEsp::under(&path));
    enrolled_failure_matrix(|| TestEsp::under(&path));
    enrolled_retention(&TestEsp::under(&path));
    enrolled_boundary_matrix(|| TestEsp::under(&path));
    fat_full_during_switch(&TestEsp::under(&path));
}

#[test]
fn injected_failure_at_each_publication_boundary_is_retryable() {
    for stop in 0.. {
        let test = TestEsp::new();
        let lock = test.lock();
        let previous = lock.read().unwrap();
        let (asset, updated) = asset_and_config(&test, b"changed asset");
        let mut steps = 0;
        let result = lock.publish(
            &previous,
            &updated,
            std::slice::from_ref(&asset),
            &mut |_, _: &Path| {
                let at = steps;
                steps += 1;
                if at == stop {
                    return Err(io::Error::other("simulated failure"));
                }
                Ok(())
            },
        );
        if stop == steps {
            assert!(result.is_ok());
            break;
        }
        assert!(result.is_err());
        let observed = lock.read().unwrap();
        assert!(
            observed.to_string() == previous.to_string()
                || observed.to_string() == updated.to_string()
        );
        assert_digests(&test.esp, &observed);
        lock.publish(&observed, &updated, &[asset], &mut NoObserver)
            .unwrap();
        assert_eq!(lock.read().unwrap().to_string(), updated.to_string());
    }
}

#[test]
fn destination_collision_stops_publication_and_keeps_old_bytes() {
    let test = TestEsp::new();
    let lock = test.lock();
    let previous = lock.read().unwrap();
    let (asset, updated) = asset_and_config(&test, b"staged asset");
    let destination = test.esp.join(asset.relative_path());
    fs::create_dir_all(destination.parent().unwrap()).unwrap();
    fs::write(&destination, b"different contents").unwrap();
    assert!(
        matches!(lock.publish(&previous, &updated, &[asset], &mut NoObserver), Err(PublishError::Collision(path)) if path == destination)
    );
    assert_eq!(fs::read(destination).unwrap(), b"different contents");
    assert_eq!(lock.read().unwrap().to_string(), previous.to_string());
}

#[test]
fn second_lock_taking_writer_observes_first_publication() {
    let test = TestEsp::new();
    let locked = test.lock();
    let previous = locked.read().unwrap();
    let (asset, new_config) = asset_and_config(&test, b"concurrent test");
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let esp = test.esp.clone();
    let config = test.config.clone();
    let worker = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let locked = LockedConfig::acquire(&esp, &config).unwrap();
        done_tx.send(locked.read().unwrap().to_string()).unwrap();
    });
    started_rx.recv().unwrap();
    assert!(matches!(
        done_rx.recv_timeout(Duration::from_millis(30)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    locked
        .publish(&previous, &new_config, &[asset], &mut NoObserver)
        .unwrap();
    drop(locked);
    assert_eq!(
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        new_config.to_string()
    );
    worker.join().unwrap();
}

#[test]
fn reference_proof_includes_manual_multiboot_aliases_and_every_target() {
    let test = TestEsp::new();
    let lock = test.lock();
    let initial = lock.read().unwrap();
    let (asset, active) = asset_and_config(&test, b"a versioned artifact");
    lock.publish(
        &initial,
        &active,
        std::slice::from_ref(&asset),
        &mut NoObserver,
    )
    .unwrap();
    let artifact = test.esp.join(asset.relative_path());
    let identity = ArtifactIdentity::new(test.esp.clone(), artifact.clone());
    let guid: Guid = "736b5698-5ae1-4dff-be2c-ef8f44a61c52".parse().unwrap();
    let manual = document(&format!(
        "/Manual\nprotocol: multiboot2\npath: uuid({guid}):/{}\n",
        asset.relative_path().display()
    ));
    let coord = DiskCoordinate::new(false, 1, 1).unwrap();
    let volume = LocalVolume::new(coord, &test.esp).unwrap().with_guid(guid);
    let mut resolver = DiskResolver::new();
    for target in [UEFI, BIOS] {
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    config: coord,
                    boot: coord,
                },
                [volume.clone()],
            )
            .unwrap();
    }
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let manual_path = test.esp.join("manual.conf");
    fs::write(&manual_path, manual.to_string()).unwrap();
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 1);
    policy.complete_inventory = true;
    policy.additional_configs.push(manual_path.clone());
    let coverage = ReferenceCoverage::analyze(&[RetainedConfig {
        path: &manual_path,
        scope: &scope,
        resolver: &resolver,
    }]);
    assert!(coverage.gaps().is_empty());
    assert!(coverage.references(&identity));

    let empty = document("# empty");
    lock.publish(&active, &empty, &[], &mut NoObserver).unwrap();
    let current = document("# clean");
    lock.publish(&empty, &current, &[], &mut NoObserver)
        .unwrap();
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .assets
            .removed
            .is_empty()
    );

    fs::write(
        &manual_path,
        "/Linux\nprotocol: linux\npath: boot():/vmlinuz-${LOADER_ARCH}\n",
    )
    .unwrap();
    fs::write(test.esp.join("vmlinuz-x86-64"), b"uefi only copy").unwrap();
    let coverage = ReferenceCoverage::analyze(&[RetainedConfig {
        path: &manual_path,
        scope: &scope,
        resolver: &resolver,
    }]);
    assert!(!coverage.gaps().is_empty());
    assert!(!coverage.can_delete(&identity));
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .assets
            .removed
            .is_empty()
    );

    policy.additional_configs.clear();
    let injected = lock.prune(context, &policy, false, &mut |step, _: &Path| {
        if step == PublishStep::BeforeCleanup {
            return Err(io::Error::other("publication barrier failed"));
        }
        Ok(())
    });
    assert!(injected.is_err());
    assert!(artifact.is_file());
    assert_eq!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .assets
            .removed,
        [artifact]
    );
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
fn enrolled_pair_retained_and_recoverable_across_publication_failures() {
    enrolled_failure_matrix(TestEsp::new);
}

fn enrolled_failure_matrix(make: impl Fn() -> TestEsp) {
    for (step, action) in [
        (PublishStep::JournalSynced, RecoveryAction::Finish),
        (PublishStep::ConfigNamed, RecoveryAction::Finish),
        (PublishStep::ConfigSynced, RecoveryAction::RestorePrevious),
        (PublishStep::BinaryStaged, RecoveryAction::Finish),
        (PublishStep::BinaryNamed, RecoveryAction::RestorePrevious),
        (PublishStep::BinarySynced, RecoveryAction::Finish),
    ] {
        let test = make();
        let lock = test.lock();
        let binary = test.esp.join("BOOTX64.EFI");
        let current = lock.read().unwrap();
        let previous_digest = hash_bytes(current.to_string().as_bytes());
        fs::write(&binary, image(previous_digest)).unwrap();
        let (asset, candidate) = asset_and_config(&test, b"enrolled artifact");
        let scope = ValidationScope::Single(UEFI);
        let resolver = disk(&test.esp, scope.targets());
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let fail = lock
            .prepare(PublicationRequest {
                before: &current,
                candidate: &candidate,
                artifacts: &[asset],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut FakeEnroll,
                },
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut |stage, path: &Path| {
                if step == stage
                    && (step != PublishStep::JournalSynced || path.join("pending.toml").is_file())
                {
                    return Err(io::Error::other("interrupted before cleanup"));
                }
                Ok(())
            });
        assert!(fail.is_err());
        assert!(matches!(lock.read(), Err(PublishError::PendingEnrollment)));
        let pairs = test.esp.join("EFI/Bootsmith/.state/root/backups");
        let backups = fs::read_dir(pairs)
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| entry.file_type().unwrap().is_dir())
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 2);
        for entry in backups {
            let pair = entry.path();
            let config = fs::read(pair.join("limine.conf")).unwrap();
            let image = fs::read(pair.join("BOOTX64.EFI")).unwrap();
            assert_eq!(enrolled_digest(&image).unwrap(), hash_bytes(&config));
        }
        drop(lock);
        let lock = test.lock();
        if step == PublishStep::BinaryNamed {
            let mixed =
                lock.recover_enrollment(RecoveryAction::RestorePrevious, &mut |stage, _: &Path| {
                    if stage == PublishStep::ConfigNamed {
                        return Err(io::Error::other("interrupted restore after config rename"));
                    }
                    Ok(())
                });
            assert!(mixed.is_err());
            assert_eq!(
                fs::read_to_string(&test.config).unwrap(),
                current.to_string()
            );
            assert_eq!(
                enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
                hash_bytes(candidate.to_string().as_bytes())
            );
        }
        assert!(
            lock.recover_enrollment(action, &mut NoObserver)
                .unwrap()
                .is_some()
        );
        let observed = lock.read().unwrap();
        let intended = if action == RecoveryAction::Finish {
            candidate
        } else {
            current
        };
        assert_eq!(observed.to_string(), intended.to_string());
        assert_eq!(
            enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
            hash_bytes(intended.to_string().as_bytes())
        );
        assert_digests(&test.esp, &observed);
    }
}

#[test]
fn enrollment_checks_effective_files_and_exempts_unhashed_efi_chainload() {
    let test = TestEsp::new();
    let binary = test.esp.join("BOOTX64.EFI");
    fs::write(&binary, image(Blake2bDigest::from_bytes([0; 64]))).unwrap();
    let kernel = b"kernel";
    let initrd = b"initrd";
    fs::write(test.esp.join("vmlinuz"), kernel).unwrap();
    fs::write(test.esp.join("initrd"), initrd).unwrap();
    fs::write(test.esp.join("shell.efi"), b"EFI shell").unwrap();
    let lock = test.lock();
    let before = lock.read().unwrap();
    let arm = BootTarget::new(Firmware::Uefi, Architecture::Aarch64, Architecture::Aarch64);
    let scope = ValidationScope::shared([UEFI, arm]).unwrap();
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let original_efi = fs::read(&binary).unwrap();
    let kernel_hash = hash_bytes(kernel);
    let initrd_hash = hash_bytes(initrd);
    let safe = format!(
        "/Linux\nprotocol: linux\npath: boot():/vmlinuz#{kernel_hash}\nmodule_path: boot():/initrd#{initrd_hash}\n/Shell\nprotocol: efi\npath: boot():/shell.efi\n"
    );
    for candidate in [
        safe.replace(&format!("#{kernel_hash}"), ""),
        safe.replace(&format!("#{initrd_hash}"), ""),
        safe.replace(&initrd_hash.to_string(), &kernel_hash.to_string()),
        format!("{safe}/Arm Only\nprotocol: linux\nif_arch: aarch64\npath: boot():/vmlinuz\n"),
    ] {
        let candidate = document(&candidate);
        let mut signer = FakeEnroll;
        let result = lock
            .prepare(PublicationRequest {
                before: &before,
                candidate: &candidate,
                artifacts: &[],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut signer,
                },
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut |_, _: &Path| panic!("unbootable candidate attempted publication"));
        assert!(matches!(
            result,
            Err(PublishError::EnrollmentReference { .. })
        ));
        assert_eq!(lock.read().unwrap().to_string(), before.to_string());
        assert_eq!(fs::read(&binary).unwrap(), original_efi);
    }
    let candidate = document(&safe);
    let update = lock
        .prepare(PublicationRequest {
            before: &before,
            candidate: &candidate,
            artifacts: &[],
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut FakeEnroll,
            },
            context: Some(context),
            minimum_free_bytes: 0,
            generation: None,
        })
        .unwrap()
        .apply(&mut NoObserver)
        .unwrap();
    assert!(update.report.binary_changed);
    assert!(update.report.rollback_config.unwrap().is_file());
    let cleared = document(&safe.replace(&format!("#{initrd_hash}"), ""));
    assert!(matches!(
        lock.prepare(PublicationRequest {
            before: &candidate,
            candidate: &cleared,
            artifacts: &[],
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut FakeEnroll
            },
            context: Some(context),
            minimum_free_bytes: 0,
            generation: None,
        })
        .unwrap()
        .apply(&mut NoObserver),
        Err(PublishError::EnrollmentReference { .. })
    ));
    assert_eq!(fs::read_to_string(&test.config).unwrap(), safe);
}

#[test]
fn recovery_rejects_foreign_config_volume_and_efi_path_before_writing() {
    let test = TestEsp::new();
    let lock = test.lock();
    let binary = test.esp.join("BOOTX64.EFI");
    let before = lock.read().unwrap();
    let old_image = image(hash_bytes(before.to_string().as_bytes()));
    fs::write(&binary, &old_image).unwrap();
    let (asset, candidate) = asset_and_config(&test, b"kernel");
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let journal = test.esp.join("EFI/Bootsmith/.state/root/pending.toml");
    let result = lock
        .prepare(PublicationRequest {
            before: &before,
            candidate: &candidate,
            artifacts: &[asset],
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut FakeEnroll,
            },
            context: Some(context),
            minimum_free_bytes: 0,
            generation: None,
        })
        .unwrap()
        .apply(&mut |step, _: &Path| {
            if step == PublishStep::JournalSynced && journal.exists() {
                return Err(io::Error::other("reboot"));
            }
            Ok(())
        });
    assert!(result.is_err());
    let pending = fs::read(&journal).unwrap();
    assert!(matches!(
        lock.recover_enrollment_for(
            &test.esp.join("OTHER.EFI"),
            RecoveryAction::Finish,
            &mut NoObserver
        ),
        Err(PublishError::RecoveryIdentity)
    ));
    drop(lock);

    let other = test.esp.join("other.conf");
    fs::write(&other, before.to_string()).unwrap();
    let wrong = LockedConfig::acquire(&test.esp, &other).unwrap();
    assert!(matches!(
        wrong.recover_enrollment(RecoveryAction::Finish, &mut NoObserver),
        Err(PublishError::RecoveryIdentity)
    ));
    assert_eq!(fs::read_to_string(other).unwrap(), before.to_string());
    drop(wrong);

    let foreign = TestEsp::new();
    fs::write(foreign.esp.join("BOOTX64.EFI"), &old_image).unwrap();
    let copied = foreign.esp.join(journal.strip_prefix(&test.esp).unwrap());
    fs::create_dir_all(copied.parent().unwrap()).unwrap();
    fs::write(&copied, &pending).unwrap();
    assert!(matches!(
        foreign
            .lock()
            .recover_enrollment(RecoveryAction::Finish, &mut NoObserver),
        Err(PublishError::RecoveryIdentity)
    ));
    assert_eq!(fs::read(copied).unwrap(), pending);
    assert_eq!(fs::read(journal).unwrap(), pending);
    assert_eq!(fs::read_to_string(binary).unwrap(), old_image);
    assert_eq!(
        fs::read_to_string(&test.config).unwrap(),
        before.to_string()
    );
    let locked = test.lock();
    assert!(
        locked
            .recover_enrollment(RecoveryAction::Finish, &mut NoObserver)
            .unwrap()
            .is_some()
    );
    assert_eq!(locked.read().unwrap().to_string(), candidate.to_string());
}

#[test]
fn identical_config_bytes_on_another_esp_cannot_authorize_prune() {
    let test = TestEsp::new();
    let foreign = TestEsp::new();
    let lock = test.lock();
    let (asset, candidate) = asset_and_config(&test, b"must stay bootable");
    lock.publish(
        &lock.read().unwrap(),
        &candidate,
        std::slice::from_ref(&asset),
        &mut NoObserver,
    )
    .unwrap();
    fs::write(&foreign.config, candidate.to_string()).unwrap();
    let relative = asset.relative_path();
    let foreign_asset = foreign.esp.join(relative);
    fs::create_dir_all(foreign_asset.parent().unwrap()).unwrap();
    fs::write(foreign_asset, b"separate file on second ESP").unwrap();

    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let wrong_resolver = disk(&foreign.esp, scope.targets());
    let proof = ReferenceCoverage::analyze(&[RetainedConfig {
        path: &foreign.config,
        scope: &scope,
        resolver: &wrong_resolver,
    }]);
    assert!(proof.gaps().is_empty());
    assert!(proof.covers(&foreign.config, &scope, &wrong_resolver));
    assert!(!proof.covers(&test.config, &scope, &resolver));
    assert!(!proof.covers(&foreign.config, &scope, &resolver));
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 1);
    policy.complete_inventory = true;
    policy.additional_configs.push(foreign.config);
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .assets
            .removed
            .is_empty()
    );
    assert!(test.esp.join(relative).is_file());

    policy.additional_configs.clear();
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .assets
            .removed
            .is_empty()
    );
    assert!(test.esp.join(relative).is_file());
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
    let options = HookOptions::new(group());
    let mut runner = FakeBuilder::default();
    let request = |options, scope, resolver| HookRequest {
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
    run_hook(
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
        run_hook(
            &lock,
            request(&uki, &scope, &resolver),
            &mut runner,
            &mut NoObserver
        ),
        Err(HookError::UkiOnBios)
    ));
    assert_eq!(runner.built.len(), built);
    assert_eq!(before.to_string(), lock.read().unwrap().to_string());
    assert_digests(&test.esp, &before);

    // Independent UEFI-only deployment permits the same UKI build.
    let uefi = ValidationScope::Single(UEFI);
    run_hook(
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
    let shipped = include_str!("../packaging/arch/90-mkinitcpio-install.hook");
    assert!(matrix(stock).is_subset(&matrix(shipped)));
    assert!(shipped.lines().any(|line| line == "NeedsTargets"));
    let pre = include_str!("../packaging/arch/60-limine-bootsmith-record-removals.hook");
    let post = include_str!("../packaging/arch/95-limine-bootsmith-reconcile-removals.hook");
    assert_eq!(matrix(pre), matrix(post));
    assert!(pre.contains("When = PreTransaction") && pre.contains("NeedsTargets"));
    assert!(post.contains("When = PostTransaction"));
    assert!(post.contains("limine-bootsmith-hook update-menu"));
    let refresh = include_str!("../packaging/arch/96-limine-bootsmith-refresh.hook");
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
    let result = run_hook_with_build_inputs(
        &lock,
        HookRequest {
            inventory: &inventory,
            targets: HookTargets {
                request: RebuildRequest::Kernels(BTreeSet::new()),
                unavailable: BTreeSet::new(),
            },
            options: &HookOptions::new(group()),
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
        PreparedHook {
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
            Ok(HookCandidate {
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
fn insufficient_space_and_mid_publication_enospc_are_retryable() {
    let test = TestEsp::new();
    let lock = test.lock();
    let before = lock.read().unwrap();
    let (artifact, candidate) = asset_and_config(&test, b"new staged kernel");
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let request = |minimum_free_bytes| PublicationRequest {
        before: &before,
        candidate: &candidate,
        artifacts: std::slice::from_ref(&artifact),
        mode: PublicationMode::Plain,
        context: Some(context),
        minimum_free_bytes,
        generation: None,
    };
    assert!(matches!(
        lock.prepare(request(u64::MAX))
            .unwrap()
            .apply(&mut NoObserver),
        Err(PublishError::InsufficientSpace { .. })
    ));
    assert!(!test.esp.join(artifact.relative_path()).exists());
    let result = lock
        .prepare(request(1))
        .unwrap()
        .apply(&mut |step, _: &Path| {
            if step == PublishStep::ConfigStaged {
                return Err(io::Error::from_raw_os_error(28));
            }
            Ok(())
        });
    assert!(
        matches!(result, Err(PublishError::Step { error, .. }) if error.raw_os_error() == Some(28))
    );
    drop(lock);
    let lock = test.lock();
    assert_eq!(lock.read().unwrap().to_string(), before.to_string());
    assert!(
        lock.prepare(request(1))
            .unwrap()
            .apply(&mut NoObserver)
            .unwrap()
            .report
            .config_changed
    );
    assert_digests(&test.esp, &lock.read().unwrap());
}

#[test]
fn enrolled_rollback_and_pins_bound_repeated_upgrades() {
    enrolled_retention(&TestEsp::new());
}

fn enrolled_retention(test: &TestEsp) {
    use std::fs::{File, FileTimes};
    use std::time::{Duration, UNIX_EPOCH};

    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 1);
    policy.complete_inventory = true;
    let binary = test.esp.join("BOOTX64.EFI");
    fs::write(&binary, image(Blake2bDigest::from_bytes([0; 64]))).unwrap();
    let lock = test.lock();
    let mut pinned_path = None;
    let mut assets = Vec::new();
    for generation in 0..4 {
        let (asset, candidate) = asset_and_config(test, format!("kernel {generation}").as_bytes());
        assets.push(test.esp.join(asset.relative_path()));
        let current = lock.read().unwrap();
        let publication = lock
            .prepare(PublicationRequest {
                before: &current,
                candidate: &candidate,
                artifacts: &[asset],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut FakeEnroll,
                },
                context: Some(context),
                minimum_free_bytes: 1,
                generation: None,
            })
            .unwrap()
            .apply(&mut NoObserver)
            .unwrap();
        let parent = publication
            .report
            .rollback_image
            .as_deref()
            .unwrap()
            .parent()
            .unwrap();
        let time = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + generation * 10);
        File::open(parent)
            .unwrap()
            .set_times(FileTimes::new().set_modified(time))
            .unwrap();
        if generation == 1 {
            policy.pinned_backups.push(parent.to_path_buf());
            pinned_path = Some(parent.to_path_buf());
        }
    }
    let preview = preview_prune(&test.esp, &test.config, context, &policy).unwrap();
    assert!(preview.assets.removed.contains(&assets[1]));
    assert!(assets[1].exists());
    let failure = lock.prune(context, &policy, false, &mut |step, _: &Path| {
        if step == PublishStep::CleanupSynced {
            return Err(io::Error::other("interrupted pair retirement"));
        }
        Ok(())
    });
    assert!(failure.is_err());
    assert!(assets.iter().all(|asset| asset.is_file()));
    drop(lock);
    let lock = test.lock();
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(assets[0].is_file()); // pinned
    assert!(!assets[1].exists()); // superseded and outside the rollback budget
    assert!(assets[2].is_file()); // retained previous
    assert!(assets[3].is_file()); // active
    policy.keep_previous = 0;
    let report = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(report.assets.removed.contains(&assets[2]));
    assert!(!assets[2].exists());
    assert!(assets[0].is_file() && assets[3].is_file());
    let pinned = pinned_path.unwrap();
    assert!(pinned.is_dir());
    assert!(
        !lock
            .prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .changed()
    );
    let store = pinned.parent().unwrap();
    let live_config = fs::read(&test.config).unwrap();
    let live_image = fs::read(&binary).unwrap();
    policy.prune_all(test.modules.join("unused-store"), machine());
    let preview = preview_prune(&test.esp, &test.config, context, &policy).unwrap();
    assert_eq!(preview.retired_pairs.len(), 1);
    let active = &preview.retired_pairs[0];
    assert_eq!(fs::read(active.join("limine.conf")).unwrap(), live_config);
    assert_eq!(fs::read(active.join("BOOTX64.EFI")).unwrap(), live_image);
    assert!(preview.backup_store.is_none());
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(!active.exists());
    assert!(pinned.is_dir() && store.join(".order.toml").is_file());
    policy.pinned_backups.clear();
    let interrupted = lock.prune(context, &policy, false, &mut |step, path: &Path| {
        if step == PublishStep::BeforeDeletion && path == store.join(".order.toml") {
            return Err(io::Error::other("interrupted index removal"));
        }
        Ok(())
    });
    assert!(interrupted.is_err());
    assert!(!pinned.exists() && store.join(".order.toml").is_file());
    let report = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert_eq!(report.backup_store.as_deref(), Some(store));
    assert!(!store.exists());
    assert_eq!(fs::read(&test.config).unwrap(), live_config);
    assert_eq!(fs::read(&binary).unwrap(), live_image);
    assert!(assets[3].is_file());
    assert!(
        !lock
            .prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .changed()
    );
    assert_digests(&test.esp, &lock.read().unwrap());
}

#[test]
fn enrolled_writer_recovers_after_each_reported_boundary() {
    enrolled_boundary_matrix(TestEsp::new);
}

fn enrolled_boundary_matrix(make: impl Fn() -> TestEsp) {
    // Drop and acquire a fresh lock after each injected interruption.
    for stop in 0.. {
        let test = make();
        let lock = test.lock();
        let binary = test.esp.join("BOOTX64.EFI");
        let pair_store = test.esp.join("EFI/Bootsmith/.state/root/backups");
        let before = lock.read().unwrap();
        fs::write(&binary, image(hash_bytes(before.to_string().as_bytes()))).unwrap();
        let (asset, candidate) = asset_and_config(&test, b"kernel");
        let scope = ValidationScope::Single(UEFI);
        let resolver = disk(&test.esp, scope.targets());
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let request = |before, runner| PublicationRequest {
            before,
            candidate: &candidate,
            artifacts: std::slice::from_ref(&asset),
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner,
            },
            context: Some(context),
            minimum_free_bytes: 0,
            generation: None,
        };
        let mut steps = 0;
        let mut published_pair = None;
        let mut signer = FakeEnroll;
        let result =
            lock.prepare(request(&before, &mut signer))
                .unwrap()
                .apply(&mut |step, path: &Path| {
                    let at = steps;
                    steps += 1;
                    if at == stop {
                        if step == PublishStep::RollbackNamed
                            && path.parent() == Some(pair_store.as_path())
                        {
                            published_pair = Some(path.to_path_buf());
                        }
                        return Err(io::Error::other("boundary interruption"));
                    }
                    Ok(())
                });
        if pair_store.try_exists().unwrap() {
            for entry in fs::read_dir(&pair_store).unwrap() {
                let entry = entry.unwrap();
                assert!(
                    !entry.file_name().to_string_lossy().starts_with(".staging-"),
                    "staging survived publication boundary {stop}: {}",
                    entry.path().display()
                );
            }
        }
        if stop == steps {
            assert!(result.is_ok());
            break;
        }
        assert!(result.is_err());
        let expected = before.to_string();
        if let Some(pair) = published_pair {
            let config = fs::read(pair.join("limine.conf")).unwrap();
            assert!(config == expected.as_bytes() || config == candidate.to_string().as_bytes());
            assert_eq!(
                fs::read(pair.join("BOOTX64.EFI")).unwrap(),
                image(hash_bytes(&config)).as_bytes()
            );
        }
        drop(lock);
        let lock = test.lock();
        if stop % 2 == 0
            && let Some(_) = lock
                .recover_enrollment(RecoveryAction::RestorePrevious, &mut NoObserver)
                .unwrap()
        {
            assert_eq!(lock.read().unwrap().to_string(), expected);
        }
        let mut signer = FakeEnroll;
        let mode = PublicationMode::Enrolled {
            binary: &binary,
            runner: &mut signer,
        };
        let (current, _) = lock.begin(&mode, &mut NoObserver).unwrap();
        assert_eq!(
            enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
            hash_bytes(current.to_string().as_bytes())
        );
        // Recreate the request with the newly read snapshot and signer.
        lock.prepare(PublicationRequest {
            before: &current,
            candidate: &candidate,
            artifacts: std::slice::from_ref(&asset),
            mode,
            context: Some(context),
            minimum_free_bytes: 0,
            generation: None,
        })
        .unwrap()
        .apply(&mut NoObserver)
        .unwrap();
        assert_eq!(lock.read().unwrap().to_string(), candidate.to_string());
        assert_digests(&test.esp, &lock.read().unwrap());
    }
}

#[test]
#[ignore = "requires Limine 12.11.3, OpenSSL, sbsign, and sbverify"]
fn signed_limine_image_embeds_exact_config_bytes() {
    use std::process::Command;

    let test = TestEsp::new();
    let source = std::env::var_os("BOOTSMITH_TEST_LIMINE_EFI").map_or_else(
        || PathBuf::from("/usr/share/limine/BOOTX64.EFI"),
        PathBuf::from,
    );
    let binary = test.esp.join("BOOTX64.EFI");
    fs::copy(&source, &binary).unwrap();
    let key = test._temp.path().join("test.key");
    let certificate = test._temp.path().join("test.crt");
    let status = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-x509",
            "-batch",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Bootsmith disposable test",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let before = document("/Original\r\nprotocol: linux\r\n");
    fs::write(&test.config, before.to_string()).unwrap();
    let lock = test.lock();
    let (asset, configured) = asset_and_config(&test, b"signed kernel");
    let configured = document(&configured.to_string().replace('\n', "\r\n"));
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let report = lock
        .prepare(PublicationRequest {
            before: &before,
            candidate: &configured,
            artifacts: &[asset],
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut LimineEnrollment {
                    unsigned_image: source.clone(),
                    key: key.clone(),
                    certificate: certificate.clone(),
                },
            },
            context: Some(DeploymentContext {
                scope: &scope,
                resolver: &resolver,
            }),
            minimum_free_bytes: 1,
            generation: None,
        })
        .unwrap()
        .apply(&mut NoObserver)
        .unwrap();
    assert!(report.report.binary_changed);
    let verified = Command::new("sbverify")
        .arg("--cert")
        .arg(&certificate)
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let config = fs::read(&test.config).unwrap();
    assert_eq!(config, configured.to_string().as_bytes());
    assert_eq!(
        enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
        hash_bytes(&config)
    );

    let edited = document(&format!("# hand edit\r\n{configured}"));
    let edited_bytes = edited.to_string();
    fs::write(&test.config, &edited_bytes).unwrap();
    let mut reenroll = limine_bootsmith::deployment::LimineReenrollment(EfiSigner {
        key: key.clone(),
        certificate: certificate.clone(),
    });
    let updated = lock
        .prepare_observed(
            PublicationRequest {
                before: &configured,
                candidate: &edited,
                artifacts: &[],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut reenroll,
                },
                context: Some(DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                }),
                minimum_free_bytes: 0,
                generation: None,
            },
            limine_bootsmith::deployment::ObservedConfig {
                bytes: Some(edited_bytes.as_bytes()),
                save_original: false,
                retain_previous: true,
            },
        )
        .unwrap()
        .apply(&mut NoObserver)
        .unwrap();
    assert!(updated.report.binary_changed);
    assert_eq!(
        enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
        hash_bytes(edited_bytes.as_bytes())
    );
    reenroll.0.verify(&binary).unwrap();

    // Use the same disposable credentials to exercise signed plain loader previews.
    let plain = TestEsp::new();
    let loader = plain.esp.join("EFI/BOOT/BOOTX64.EFI");
    fs::create_dir_all(loader.parent().unwrap()).unwrap();
    fs::copy(&source, &loader).unwrap();
    let signer = EfiSigner { key, certificate };
    signer.sign(&loader).unwrap();
    let signed = fs::read(&loader).unwrap();
    let package = plain._temp.path().join("package.efi");
    fs::copy(&source, &package).unwrap();
    let mut resolver = disk(&plain.esp, scope.targets());
    resolver.set_fallback(EfiFallback {
        primary: loader.clone(),
        enabled: true,
        secure_boot: Some(true),
        signer: Some(EfiSigner {
            key: plain._temp.path().join("unavailable-private-key"),
            certificate: signer.certificate.clone(),
        }),
        replacement: Some(package.clone()),
    });
    let config = inspect_config(Some(&plain.esp), &plain.config).unwrap();
    let request = || PublicationRequest {
        before: &config,
        candidate: &config,
        artifacts: &[],
        context: Some(DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        }),
        mode: PublicationMode::Plain,
        minimum_free_bytes: 0,
        generation: None,
    };
    let preview = || preview_publication(&plain.esp, &plain.config, &request()).unwrap();
    assert!(!preview());
    let report = plain
        .lock()
        .prepare(request())
        .unwrap()
        .apply(&mut NoObserver)
        .unwrap()
        .report;
    assert!(!report.binary_changed);
    assert_eq!(fs::read(&loader).unwrap(), signed);

    let mut different_source = fs::read(&source).unwrap();
    let text = EfiImage::parse(&different_source)
        .unwrap()
        .section(".text")
        .unwrap();
    let offset = text.as_ptr() as usize - different_source.as_ptr() as usize;
    different_source[offset] ^= 0x80;
    fs::write(&package, different_source).unwrap();
    assert!(preview());
    assert_eq!(fs::read(&loader).unwrap(), signed);

    fs::copy(&source, &package).unwrap();
    let mut corrupted = signed;
    let pe_offset = u32::from_le_bytes(corrupted[0x3c..0x40].try_into().unwrap()) as usize;
    let cert_entry = pe_offset + 24 + 112 + 32;
    let cert_offset =
        u32::from_le_bytes(corrupted[cert_entry..cert_entry + 4].try_into().unwrap()) as usize;
    corrupted[cert_offset + 8] ^= 0xff;
    fs::write(&loader, &corrupted).unwrap();
    assert!(signer.verify(&loader).is_err());
    assert!(preview());
    assert_eq!(fs::read(&loader).unwrap(), corrupted);
}

fn fat_full_during_switch(test: &TestEsp) {
    use std::io::Write;

    let lock = test.lock();
    let before = lock.read().unwrap();
    let (artifact, candidate) = asset_and_config(test, b"kernel staged before the disk fills");
    let filler = test.esp.join("fill.bin");
    let interrupted = lock.publish(
        &before,
        &candidate,
        std::slice::from_ref(&artifact),
        &mut |step, _: &Path| {
            if step == PublishStep::ArtifactSynced {
                let mut file = fs::File::create(&filler)?;
                let chunk = vec![0_u8; 1024 * 1024];
                for size in [chunk.len(), 512] {
                    loop {
                        match file.write_all(&chunk[..size]) {
                            Ok(()) => {}
                            Err(error) if error.kind() == io::ErrorKind::StorageFull => break,
                            Err(error) => return Err(error),
                        }
                    }
                }
                file.sync_all()?;
            }
            Ok(())
        },
    );
    assert!(
        matches!(&interrupted, Err(PublishError::Io(error) | PublishError::Step { error, .. }) if error.kind() == io::ErrorKind::StorageFull),
        "expected the exhausted FAT volume to reject publication: {interrupted:?}"
    );
    drop(lock);
    assert_eq!(
        fs::read_to_string(&test.config).unwrap(),
        before.to_string()
    );
    fs::remove_file(filler).unwrap();
    let lock = test.lock();
    let report = lock
        .publish(
            &lock.read().unwrap(),
            &candidate,
            &[artifact],
            &mut NoObserver,
        )
        .unwrap();
    assert!(report.config_changed);
    assert_digests(&test.esp, &lock.read().unwrap());
}

#[test]
fn older_journal_is_rejected_without_changing_the_active_config() {
    let test = TestEsp::new();
    let before = fs::read(&test.config).unwrap();
    let lock = test.lock();
    let journal = test.esp.join("EFI/Bootsmith/.state/root/pending.toml");
    let obsolete = b"bootsmith-enrollment-1\nBOOTX64.EFI\n";
    fs::write(&journal, obsolete).unwrap();
    assert!(matches!(
        lock.recover_enrollment(RecoveryAction::Finish, &mut NoObserver),
        Err(PublishError::InvalidEnrollment)
    ));
    assert_eq!(fs::read(&journal).unwrap(), obsolete);
    assert_eq!(fs::read(&test.config).unwrap(), before);
}

#[test]
fn enrollment_blocks_fatal_menu_and_native_protocol_and_checks_riscv_startup_dtb() {
    let test = TestEsp::new();
    let (asset, valid) = asset_and_config(&test, b"verified kernel");
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    for (text, reason) in [
        (format!("{valid}\n///Bad depth\n"), "parent"),
        (format!("{valid}\n{}Bad depth\n", "/".repeat(65)), "nested"),
        (
            valid
                .to_string()
                .replace("protocol: linux", "protocol: limine"),
            "internal modules",
        ),
    ] {
        let config = document(&text);
        let result = validate_enrollment(&test.esp, &config, context, std::slice::from_ref(&asset));
        assert!(
            matches!(result, Err(PublishError::EnrollmentReference {reason: message, ..}) if message.contains(reason))
        );
    }
    let nonfatal = document(&format!("ignored text\n{valid}"));
    validate_enrollment(&test.esp, &nonfatal, context, std::slice::from_ref(&asset)).unwrap();
    let expanded = document(&format!("${{BROKEN}}=///Bad child\n{valid}\n${{BROKEN}}\n"));
    let result = validate_enrollment(&test.esp, &expanded, context, std::slice::from_ref(&asset));
    assert!(
        matches!(result, Err(PublishError::EnrollmentReference { origin, .. }) if !origin.macros.is_empty())
    );
    let ignored = document(&format!(
        "{valid}\n/Native Limine on BIOS\nprotocol: limine\nif_fw_type: BIOS\npath: boot():/unavailable\n"
    ));
    validate_enrollment(&test.esp, &ignored, context, std::slice::from_ref(&asset)).unwrap();
    let native = document(
        &valid
            .to_string()
            .replace("protocol: linux", "protocol: limine"),
    );
    let plain = test.lock();
    plain
        .publish(
            &plain.read().unwrap(),
            &native,
            std::slice::from_ref(&asset),
            &mut NoObserver,
        )
        .unwrap();
    assert!(
        plain
            .read()
            .unwrap()
            .to_string()
            .contains("protocol: limine")
    );
    drop(plain);

    let riscv: BootTarget = "UEFI/riscv64/riscv64".parse().unwrap();
    let scope = ValidationScope::Single(riscv);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let local = test.esp.join("local.dtb");
    let global = test.esp.join("startup.dtb");
    fs::write(&local, b"local DTB").unwrap();
    let local = hash_file(&local).unwrap();
    let use_dtb = |global: &str| {
        document(&format!(
            "global_dtb: {global}\n{valid}\ndtb_path: boot():/local.dtb#{local}\n"
        ))
    };
    let startup = hash_bytes(b"startup DTB");
    let valid_global = format!("boot():/startup.dtb#{startup}");
    assert!(
        validate_enrollment(
            &test.esp,
            &use_dtb(&valid_global),
            context,
            std::slice::from_ref(&asset)
        )
        .is_err()
    );
    fs::write(&global, b"wrong DTB").unwrap();
    assert!(
        validate_enrollment(
            &test.esp,
            &use_dtb(&valid_global),
            context,
            std::slice::from_ref(&asset)
        )
        .is_err()
    );
    fs::write(&global, b"startup DTB").unwrap();
    assert!(
        validate_enrollment(
            &test.esp,
            &use_dtb("boot():/startup.dtb"),
            context,
            std::slice::from_ref(&asset)
        )
        .is_err()
    );
    validate_enrollment(&test.esp, &use_dtb(&valid_global), context, &[asset]).unwrap();
}

#[test]
fn ordinary_cleanup_keeps_the_last_kernel_used_by_the_repair_copy() {
    let test = TestEsp::new();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let (asset, old) = asset_and_config(&test, b"old kernel");
    let kernel = test.esp.join(asset.relative_path());
    let current = lock.read().unwrap();
    lock.publish(&current, &old, &[asset], &mut NoObserver)
        .unwrap();
    lock.publish(&old, &current, &[], &mut NoObserver).unwrap();
    let repair = test
        .esp
        .join("EFI/Bootsmith/.state/root/before-repair.conf");
    fs::write(&repair, old.to_string()).unwrap();
    let mut policy = RetentionPolicy::new(1, 0);
    policy.complete_inventory = true;
    let report = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(!report.retired_pairs.is_empty());
    assert!(report.assets.removed.is_empty());
    assert_eq!(fs::read(&kernel).unwrap(), b"old kernel");
    policy.prune_all(test.modules.join("unused-store"), machine());
    // Without a matching receipt, full cleanup must also retain the copy.
    let unverified = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(unverified.repair_backup.is_none());
    assert!(unverified.assets.removed.is_empty());
    assert!(kernel.exists() && repair.exists());
    fs::write(
        repair.with_extension("digest"),
        hash_bytes(old.to_string().as_bytes()).to_string(),
    )
    .unwrap();
    let full = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert_eq!(full.repair_backup.as_ref(), Some(&repair));
    assert!(!kernel.exists() && !repair.exists());
}

#[test]
fn cleanup_retries_interrupted_repair_receipt_deletion() {
    let test = TestEsp::new();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 0);
    policy.prune_all(test.modules.join("unused-store"), machine());
    let repair = test
        .esp
        .join("EFI/Bootsmith/.state/root/before-repair.conf");
    let receipt = repair.with_extension("digest");
    fs::create_dir_all(repair.parent().unwrap()).unwrap();
    let original = "# previous menu\n";
    fs::write(&repair, original).unwrap();
    let digest = hash_bytes(original.as_bytes()).to_string();
    fs::write(&receipt, &digest).unwrap();
    fs::write(
        &test.config,
        "wallpaper: boot():/EFI/Bootsmith/.state/root/before-repair.digest\n",
    )
    .unwrap();
    let protected = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(!protected.changed());
    assert!(
        protected
            .blockers
            .iter()
            .any(|reason| reason.contains("references an older backup")),
        "{protected:?}"
    );
    assert!(repair.exists() && receipt.exists());
    fs::write(&test.config, "# active config\n").unwrap();
    let plan = preview_prune(&test.esp, &test.config, context, &policy).unwrap();
    assert_eq!(plan.reclaimed_bytes, (original.len() + digest.len()) as u64);
    let interrupted = lock.prune(context, &policy, false, &mut |step, path: &Path| {
        if step == PublishStep::BeforeDeletion && path == receipt {
            return Err(io::Error::other("interrupted"));
        }
        Ok(())
    });
    assert!(interrupted.is_err());
    assert!(!repair.exists() && receipt.exists());
    let preview = preview_prune(&test.esp, &test.config, context, &policy).unwrap();
    assert!(preview.changed() && receipt.exists());
    assert_eq!(preview.reclaimed_bytes, digest.len() as u64);
    assert!(preview.repair_backup.is_none());
    assert_eq!(preview.orphaned_receipt.as_ref(), Some(&receipt));
    let changed = lock.prune(context, &policy, false, &mut |step, _: &Path| {
        if step == PublishStep::BeforeCleanup {
            fs::write(&receipt, "unrelated")?;
        }
        Ok(())
    });
    assert!(changed.is_err());
    assert!(
        !lock
            .prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .changed()
    );
    assert_eq!(fs::read_to_string(&receipt).unwrap(), "unrelated");
    fs::write(&receipt, digest).unwrap();
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .changed()
    );
    assert!(!receipt.exists());
    assert!(
        !lock
            .prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .changed()
    );
}

#[test]
fn fresh_prune_retires_confirmed_missing_inventory_records_without_unlinking() {
    let test = TestEsp::new();
    let lock = test.lock();
    let before = lock.read().unwrap();
    let (asset, candidate) = asset_and_config(&test, b"not yet copied");
    let failed = lock.publish(
        &before,
        &candidate,
        std::slice::from_ref(&asset),
        &mut |step, _: &Path| {
            if step == PublishStep::InventorySynced {
                return Err(io::Error::other("stopped before the artifact was copied"));
            }
            Ok(())
        },
    );
    assert!(failed.is_err());
    drop(lock);
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let policy = RetentionPolicy::new(1, 1);
    let preview = preview_prune(&test.esp, &test.config, context, &policy).unwrap();
    assert_eq!(
        preview.stale_records,
        [test.esp.join(asset.relative_path())]
    );
    assert!(preview.assets.removed.is_empty());

    let lock = test.lock();
    let cleaned = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert_eq!(cleaned.stale_records, preview.stale_records);
    assert!(
        lock.prune(context, &policy, false, &mut NoObserver)
            .unwrap()
            .stale_records
            .is_empty()
    );
}

#[test]
fn application_state_keys_cannot_address_transaction_files() {
    let test = TestEsp::new();
    let lock = test.lock();
    let before = lock.read().unwrap().to_string();
    for key in [
        "../limine.conf",
        "limine.conf",
        "EFI/Bootsmith/.state/lock",
        "EFI/Bootsmith/.state/root/pending.toml",
        "EFI/Bootsmith/.state/root/inventory.toml",
        "other/file",
    ] {
        assert!(lock.write_state(key, Some(b"bad data")).is_err());
        assert!(lock.write_state(key, None).is_err());
    }
    assert_eq!(lock.read().unwrap().to_string(), before);
}

#[test]
#[ignore = "requires Linux user and mount namespaces"]
fn a_covering_bind_mount_cannot_receive_deployment_writes() {
    use std::process::Command;
    if std::env::var_os("BOOTSMITH_TEST_MOUNT_NAMESPACE").is_none() {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "a_covering_bind_mount_cannot_receive_deployment_writes",
                "--nocapture",
            ])
            .env("BOOTSMITH_TEST_MOUNT_NAMESPACE", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let test = TestEsp::new();
    let covering = test._temp.path().join("covering");
    fs::create_dir(&covering).unwrap();
    fs::write(covering.join("limine.conf"), "# decoy\n").unwrap();
    let nested = test.esp.join("config");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("limine.conf"), "# nested current\n").unwrap();
    let mount = |target: &Path| {
        assert!(
            Command::new("mount")
                .arg("--bind")
                .arg(&covering)
                .arg(target)
                .status()
                .unwrap()
                .success()
        )
    };
    let unmount = |target: &Path| {
        assert!(
            Command::new("umount")
                .arg(target)
                .status()
                .unwrap()
                .success()
        )
    };

    mount(&nested);
    assert!(LockedConfig::acquire(&test.esp, &nested.join("limine.conf")).is_err());
    unmount(&nested);
    assert!(!test.esp.join("EFI/Bootsmith/.state/lock").exists());

    let lock = test.lock();
    let before = lock.read().unwrap();
    let (artifact, candidate) = asset_and_config(&test, b"remains on original filesystem");
    let asset_directory = test.esp.join("EFI/Bootsmith/kernels");
    fs::create_dir_all(&asset_directory).unwrap();
    mount(&asset_directory);
    assert!(
        lock.publish(
            &before,
            &candidate,
            std::slice::from_ref(&artifact),
            &mut NoObserver,
        )
        .is_err()
    );
    assert_eq!(fs::read_dir(&covering).unwrap().count(), 1);
    assert_eq!(lock.read().unwrap().to_string(), before.to_string());
    unmount(&asset_directory);

    let interrupted = lock.publish(&before, &candidate, &[artifact], &mut |step, _: &Path| {
        if step == PublishStep::ConfigStaged {
            mount(&test.esp);
        }
        Ok(())
    });
    assert!(interrupted.is_err());
    assert_eq!(fs::read_dir(&covering).unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(covering.join("limine.conf")).unwrap(),
        "# decoy\n"
    );
    unmount(&test.esp);
    assert_eq!(lock.read().unwrap().to_string(), before.to_string());
    let store = test._temp.path().join("store");
    let producer = limine_bootsmith::manifest::ProducerStore::open(&store, machine()).unwrap();
    let scratch = store
        .join(".bootsmith-work")
        .join(MACHINE)
        .join("build-mounted");
    fs::create_dir(&scratch).unwrap();
    drop(producer);
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 1);
    policy.prune_all(store, machine());
    mount(&scratch);
    let report = lock
        .prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(
        report
            .blockers
            .iter()
            .any(|message| message.contains("unverified workspace")),
        "{report:?}"
    );
    assert!(covering.join("limine.conf").exists());
    unmount(&scratch);
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    assert!(!scratch.exists());
}

#[test]
fn revisiting_an_old_generation_protects_it_as_immediate_rollback() {
    use std::fs::{File, FileTimes};
    use std::time::{Duration, UNIX_EPOCH};

    let test = TestEsp::new();
    let lock = test.lock();
    let binary = test.esp.join("BOOTX64.EFI");
    fs::write(&binary, image(Blake2bDigest::from_bytes([0; 64]))).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let (a, config_a) = asset_and_config(&test, b"generation A");
    let (b, config_b) = asset_and_config(&test, b"generation B");
    let (c, config_c) = asset_and_config(&test, b"generation C");
    let mut previous = None;
    for (number, (asset, next)) in [
        (&a, &config_a),
        (&b, &config_b),
        (&a, &config_a),
        (&c, &config_c),
    ]
    .into_iter()
    .enumerate()
    {
        let before = lock.read().unwrap();
        let publication = lock
            .prepare(PublicationRequest {
                before: &before,
                candidate: next,
                artifacts: std::slice::from_ref(asset),
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut FakeEnroll,
                },
                context: Some(context),
                minimum_free_bytes: 1,
                generation: None,
            })
            .unwrap()
            .apply(&mut NoObserver)
            .unwrap()
            .report;
        let rollback = publication.rollback_image.as_ref().unwrap();
        let time = UNIX_EPOCH
            + Duration::from_secs(if number == 2 {
                1_700_000_100
            } else {
                1_700_000_000
            });
        File::open(rollback.parent().unwrap())
            .unwrap()
            .set_times(FileTimes::new().set_modified(time))
            .unwrap();
        previous = Some(publication);
    }
    drop(lock);
    let lock = test.lock();
    let mut policy = RetentionPolicy::new(1, 1);
    policy.complete_inventory = true;
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
    let previous = previous.unwrap();
    assert!(previous.rollback_image.unwrap().is_file());
    assert_eq!(
        fs::read_to_string(previous.rollback_config.unwrap()).unwrap(),
        config_a.to_string()
    );
    assert!(test.esp.join(a.relative_path()).is_file());
    assert!(!test.esp.join(b.relative_path()).exists());
}

#[test]
#[ignore = "requires root, loop devices, and disposable FAT32 mounts"]
fn fat_identity_survives_device_renumbering_and_v2_conversion() {
    use std::process::Command;

    fn command(program: &str, args: &[&std::ffi::OsStr]) -> String {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }
    struct LoopFixture<'a> {
        image: &'a Path,
        mount: &'a Path,
        device: String,
    }
    impl LoopFixture<'_> {
        fn attach(&self) -> String {
            command(
                "losetup",
                &["--find".as_ref(), "--show".as_ref(), self.image.as_os_str()],
            )
        }
        fn remount(&mut self) {
            let next = self.attach();
            assert_ne!(self.device, next);
            command("umount", &[self.mount.as_os_str()]);
            command("losetup", &["--detach".as_ref(), self.device.as_ref()]);
            self.device = next;
            command("mount", &[self.device.as_ref(), self.mount.as_os_str()]);
        }
    }
    impl Drop for LoopFixture<'_> {
        fn drop(&mut self) {
            if !self.device.is_empty() {
                let _ = Command::new("umount").arg(self.mount).status();
                let _ = Command::new("losetup")
                    .arg("--detach")
                    .arg(&self.device)
                    .status();
            }
        }
    }
    for action in [RecoveryAction::Finish, RecoveryAction::RestorePrevious] {
        let temp = tempfile::tempdir().unwrap();
        let disk_image = temp.path().join("esp.img");
        fs::File::create(&disk_image)
            .unwrap()
            .set_len(128 * 1024 * 1024)
            .unwrap();
        command(
            "mkfs.fat",
            &[
                "-F".as_ref(),
                "32".as_ref(),
                "-i".as_ref(),
                "1234ABCD".as_ref(),
                disk_image.as_os_str(),
            ],
        );
        let boot = temp.path().join("mount");
        fs::create_dir(&boot).unwrap();
        let identity = EspIdentity {
            filesystem_uuid: "1234-ABCD".into(),
            partition_uuid: None,
        };
        fs::write(
            boot.join("limine.conf"),
            "# old bytes underneath the mount\n",
        )
        .unwrap();
        assert!(
            LockedConfig::acquire_bound(&boot, &boot.join("limine.conf"), Some(&identity)).is_err()
        );
        assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
        let mut fixture = LoopFixture {
            image: &disk_image,
            mount: &boot,
            device: String::new(),
        };
        fixture.device = fixture.attach();
        command("mount", &[fixture.device.as_ref(), boot.as_os_str()]);
        let config = boot.join("limine.conf");
        let binary = boot.join("BOOTX64.EFI");
        let previous = "# previous\n";
        fs::write(&config, previous).unwrap();
        fs::write(&binary, image(hash_bytes(previous.as_bytes()))).unwrap();
        let source = temp.path().join("kernel");
        fs::write(&source, b"boot image").unwrap();
        let asset =
            StagedArtifact::from_file(&source, machine(), &key(), AssetKind::Kernel).unwrap();
        let candidate = document(&format!(
            "/Linux\nprotocol: linux\npath: {}\n",
            asset.uri().unwrap()
        ));
        let nested = boot.join("nested");
        let cover = boot.join("cover");
        fs::create_dir(&nested).unwrap();
        fs::create_dir(&cover).unwrap();
        fs::write(nested.join("limine.conf"), previous).unwrap();
        command(
            "mount",
            &["--bind".as_ref(), cover.as_os_str(), nested.as_os_str()],
        );
        let rejected =
            LockedConfig::acquire_bound(&boot, &nested.join("limine.conf"), Some(&identity));
        command("umount", &[nested.as_os_str()]);
        assert!(rejected.is_err());
        assert_eq!(fs::read_dir(cover).unwrap().count(), 0);
        let scope = ValidationScope::Single(UEFI);
        let mut resolver = disk(&boot, scope.targets());
        resolver.expect_esp(identity.clone());
        let lock = LockedConfig::acquire_bound(&boot, &config, Some(&identity)).unwrap();
        let before = lock.read().unwrap();
        let interrupted = lock
            .prepare(PublicationRequest {
                before: &before,
                candidate: &candidate,
                artifacts: &[asset],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut FakeEnroll,
                },
                context: Some(DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                }),
                minimum_free_bytes: 1,
                generation: None,
            })
            .unwrap()
            .apply(&mut |step, _: &Path| {
                if step == PublishStep::ConfigNamed {
                    Err(io::Error::other("interrupt during active switch"))
                } else {
                    Ok(())
                }
            });
        assert!(interrupted.is_err());
        drop(lock);
        fixture.remount();
        let journal = boot.join("EFI/Bootsmith/.state/root/pending.toml");
        let expected_journal = fs::read(&journal).unwrap();
        let clone = temp.path().join("cloned-esp.img");
        fs::copy(&disk_image, &clone).unwrap();
        let mut wrong_volume = LoopFixture {
            image: &clone,
            mount: &boot,
            device: String::new(),
        };
        wrong_volume.device = wrong_volume.attach();
        command("mount", &[wrong_volume.device.as_ref(), boot.as_os_str()]);
        assert_eq!(fs::read(&journal).unwrap(), expected_journal);
        assert!(matches!(
            LockedConfig::acquire_bound(&boot, &config, Some(&identity)),
            Err(PublishError::Configuration(reason))
                if reason.contains("does not uniquely identify")
        ));
        drop(wrong_volume);
        assert_eq!(fs::read(&journal).unwrap(), expected_journal);
        let wrong_config = boot.join("unrelated.conf");
        fs::write(&wrong_config, fs::read(&config).unwrap()).unwrap();
        let wrong = LockedConfig::acquire_bound(&boot, &wrong_config, Some(&identity)).unwrap();
        assert!(
            wrong
                .recover_enrollment_for(&binary, action, &mut NoObserver)
                .is_err()
        );
        drop(wrong);
        let recovery_identity = EspIdentity {
            filesystem_uuid: identity.filesystem_uuid.to_ascii_lowercase(),
            partition_uuid: None,
        };
        let lock = LockedConfig::acquire_bound(&boot, &config, Some(&recovery_identity)).unwrap();
        let recovered = lock
            .recover_enrollment_for(&binary, action, &mut NoObserver)
            .unwrap()
            .unwrap();
        let wanted = match action {
            RecoveryAction::Finish => candidate.to_string(),
            _ => previous.to_owned(),
        };
        assert_eq!(lock.read().unwrap().to_string(), wanted);
        drop(lock);
        resolver.expect_esp(identity.clone());
        let lock = LockedConfig::acquire_bound(&boot, &config, Some(&identity)).unwrap();
        let mut retention = RetentionPolicy::new(1, 1);
        retention.complete_inventory = true;
        lock.prune(
            DeploymentContext {
                scope: &scope,
                resolver: &resolver,
            },
            &retention,
            false,
            &mut NoObserver,
        )
        .unwrap();
        assert!(recovered.rollback_config.unwrap().is_file());
        assert!(recovered.rollback_image.unwrap().is_file());
        drop(lock);
        command("umount", &[boot.as_os_str()]);
        command("fsck.fat", &["-n".as_ref(), fixture.device.as_ref()]);
        command("losetup", &["--detach".as_ref(), fixture.device.as_ref()]);
        fixture.device.clear();
    }
}

#[test]
fn an_offline_firmware_delegation_depends_on_the_unchanged_unique_record() {
    let test = TestEsp::new();
    let scope = ValidationScope::Single(UEFI);
    let digest = hash_bytes(b"known EFI device path and load options");
    let source = document(&format!(
        "/Windows\nprotocol: efi_boot_entry\nentry: Windows Boot Manager\nbootsmith_firmware: {digest}\n"
    ));
    let preflight = |resolver: &DiskResolver, config: &Document| {
        validate_enrollment(
            &test.esp,
            config,
            DeploymentContext {
                scope: &scope,
                resolver,
            },
            &[],
        )
    };
    let mut resolver = disk(&test.esp, scope.targets());
    assert!(preflight(&resolver, &source).is_err());
    resolver.record_firmware_option("WINDOWS BOOT MANAGER", Some(digest));
    preflight(&resolver, &source).unwrap();
    let direct =
        document("/Windows\nprotocol: efi\npath: boot():/EFI/Microsoft/Boot/bootmgfw.efi\n");
    assert!(matches!(preflight(&resolver, &direct),
        Err(PublishError::EnrollmentReference {reason, ..}) if reason.contains("mount the expected boot volume")));
    resolver.record_firmware_option("Windows Boot Manager", Some(digest));
    assert!(preflight(&resolver, &source).is_err());
    let mut changed = disk(&test.esp, scope.targets());
    changed.record_firmware_option(
        "Windows Boot Manager",
        Some(hash_bytes(b"changed load options")),
    );
    assert!(preflight(&changed, &source).is_err());
}

#[test]
fn restoring_an_enrolled_menu_checks_its_live_recovery_bundle_and_default() {
    let test = TestEsp::new();
    let uki = test.esp.join("recovery.efi");
    let addon = test.esp.join("root.addon.efi");
    fs::write(&uki, b"initial recovery UKI").unwrap();
    fs::write(&addon, b"initial add-on").unwrap();
    let previous = document(&format!(
        "default_entry: Recovery\n/Recovery\nprotocol: efi\npath: boot():/recovery.efi#{}\nbootsmith_recovery_addon: boot():/root.addon.efi#{}\n",
        hash_file(&uki).unwrap(),
        hash_file(&addon).unwrap()
    ));
    fs::write(&test.config, previous.to_string()).unwrap();
    let binary = test.esp.join("BOOTX64.EFI");
    fs::write(&binary, image(hash_bytes(previous.to_string().as_bytes()))).unwrap();
    let lock = test.lock();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let (asset, next) = asset_and_config(&test, b"updated Linux kernel");
    let pending = lock
        .prepare(PublicationRequest {
            before: &previous,
            candidate: &next,
            artifacts: &[asset],
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut FakeEnroll,
            },
            context: Some(context),
            minimum_free_bytes: 1,
            generation: None,
        })
        .unwrap()
        .apply(&mut |step, _: &Path| {
            if step == PublishStep::BinarySynced {
                Err(io::Error::other("stop before clearing journal"))
            } else {
                Ok(())
            }
        });
    assert!(pending.is_err());
    fs::remove_file(&addon).unwrap();
    assert!(
        matches!(lock.recover_enrollment(RecoveryAction::RestorePrevious, &mut NoObserver),
        Err(PublishError::Configuration(reason)) if reason.contains("restored default"))
    );
    assert!(
        test.esp
            .join("EFI/Bootsmith/.state/root/pending.toml")
            .is_file()
    );
    fs::write(addon, b"replacement add-on").unwrap();
    let report = lock
        .recover_enrollment(RecoveryAction::RestorePrevious, &mut NoObserver)
        .unwrap()
        .unwrap();
    assert!(report.notes.iter().any(|note| note.contains("has changed")));
    assert_eq!(lock.read().unwrap().to_string(), previous.to_string());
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
        let result = run_hook(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: &HookOptions::new(group()),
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
    let result = run_hook(
        &test.lock(),
        HookRequest {
            inventory: &inventory,
            targets: HookTargets {
                request: RebuildRequest::All,
                unavailable: BTreeSet::new(),
            },
            options: &HookOptions::new(group()),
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
    assert!(matches!(result, Err(HookError::MixedRebuildCpu)));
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
    let mut options = HookOptions::new(group());
    options.track_generator = true;
    let mut runner = NamedRunner("vendor-initrd", FakeBuilder::default());
    let result = run_hook(
        &lock,
        HookRequest {
            inventory: &inventory,
            targets: HookTargets {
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
fn edited_enrollment_recovers_an_interrupted_refresh_without_archiving_mismatched_bytes() {
    let test = TestEsp::new();
    let binary = test.esp.join("BOOTX64.EFI");
    let before = fs::read(&test.config).unwrap();
    fs::write(&binary, image(hash_bytes(&before))).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let lock = test.lock();
    let original = lock.read().unwrap();
    let (asset, valid) = asset_and_config(&test, b"kernel bytes");
    lock.prepare(PublicationRequest {
        before: &original,
        candidate: &valid,
        artifacts: std::slice::from_ref(&asset),
        mode: PublicationMode::Enrolled {
            binary: &binary,
            runner: &mut FakeEnroll,
        },
        context: Some(context),
        minimum_free_bytes: 0,
        generation: None,
    })
    .unwrap()
    .apply(&mut NoObserver)
    .unwrap();

    let installed = test.esp.join(asset.relative_path());
    fs::write(&installed, b"manually changed kernel bytes").unwrap();
    let edited = format!("# manually edited\n{valid}");
    fs::write(&test.config, &edited).unwrap();
    let candidate = document(&edited.replace(
        &format!("#{}", asset.digest()),
        &format!("#{}", hash_file(&installed).unwrap()),
    ));
    let failure = lock
        .prepare_observed(
            PublicationRequest {
                before: &valid,
                candidate: &candidate,
                artifacts: &[],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut FakeEnroll,
                },
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            },
            limine_bootsmith::deployment::ObservedConfig {
                bytes: Some(edited.as_bytes()),
                save_original: true,
                retain_previous: true,
            },
        )
        .unwrap()
        .apply(&mut |step, _: &Path| {
            if step == PublishStep::ConfigNamed {
                return Err(io::Error::other(
                    "interrupt before installing the matching loader",
                ));
            }
            Ok(())
        });
    assert!(failure.is_err());
    drop(lock);

    let lock = test.lock();
    let interrupted_restore = lock.recover_enrollment_for(
        &binary,
        RecoveryAction::RestorePrevious,
        &mut |step, _: &Path| {
            if step == PublishStep::ConfigNamed {
                return Err(io::Error::other(
                    "interrupt while restoring the previous config",
                ));
            }
            Ok(())
        },
    );
    assert!(interrupted_restore.is_err());
    let report = lock
        .recover_enrollment_for(&binary, RecoveryAction::Finish, &mut NoObserver)
        .unwrap()
        .unwrap();
    assert_eq!(lock.read().unwrap().to_string(), candidate.to_string());
    assert_eq!(
        enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
        hash_bytes(candidate.to_string().as_bytes())
    );
    assert_eq!(
        fs::read_to_string(report.rollback_config.unwrap()).unwrap(),
        valid.to_string()
    );
    assert_eq!(
        fs::read_to_string(
            test.esp
                .join("EFI/Bootsmith/.state/root/before-repair.conf")
        )
        .unwrap(),
        edited
    );
    let replacement = lock.resolve_asset_collision(asset.clone()).unwrap();
    assert_ne!(replacement.relative_path(), asset.relative_path());
    assert_eq!(
        fs::read(installed).unwrap(),
        b"manually changed kernel bytes"
    );
}

#[test]
fn plain_backups_rotate_with_the_default_even_without_complete_artifact_inventory() {
    let test = TestEsp::new();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    fs::write(test.esp.join("background.qoi"), b"user-owned").unwrap();
    // An obsolete store must have no effect on rotation.
    let old = test.esp.join(".limine-bootsmith-pairs");
    fs::create_dir(&old).unwrap();
    fs::write(old.join("sentinel"), b"legacy contents").unwrap();
    let lock = test.lock();
    for generation in 0..5 {
        let current = lock.read().unwrap();
        let next = document(&format!(
            "# generation {generation}\nwallpaper: boot():/background.qoi\n"
        ));
        let publication = lock
            .prepare(PublicationRequest {
                before: &current,
                candidate: &next,
                artifacts: &[],
                mode: PublicationMode::Plain,
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut NoObserver)
            .unwrap()
            .prune(context, &RetentionPolicy::default(), &mut NoObserver)
            .unwrap();
        assert!(publication.report.retention.unwrap().blockers.is_empty());
    }
    let backups = lock.backup_configs(&PublicationMode::Plain).unwrap();
    assert_eq!(backups.len(), 2);
    assert!(backups[0].to_string().contains("generation 3"));
    assert!(backups[1].to_string().contains("generation 2"));
    assert_eq!(
        fs::read(test.esp.join("background.qoi")).unwrap(),
        b"user-owned"
    );
    assert_eq!(fs::read(old.join("sentinel")).unwrap(), b"legacy contents");
}

#[test]
fn fresh_menu_replaces_an_unreadable_config_only_after_all_kernels_build() {
    use limine_bootsmith::{
        arch::{HookCandidate, PreparedHook, run_hook_with_config},
        deployment::ObservedConfig,
    };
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
    let options = HookOptions::new(group());
    let retention = RetentionPolicy::default();
    let store = test._temp.path().join("producer");
    let build = |runner: &mut FakeBuilder| {
        run_hook_with_config(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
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
            PreparedHook {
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
                Ok(HookCandidate {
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
    let script = include_str!("../packaging/arch/limine-bootsmith-hook")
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
    assert_eq!(
        fs::read_to_string(dir.path().join("calls")).unwrap(),
        "hook bootstrap\nhook bootstrap\nhook capture-removals\nhook bootstrap\n"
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
        run_hook(
            &lock,
            HookRequest {
                inventory: &inventory,
                targets: HookTargets {
                    request: RebuildRequest::All,
                    unavailable: Default::default(),
                },
                options: &HookOptions::new(group()),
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
        [HookCleanupFailure::Retention(PublishError::Step {
            step: PublishStep::CleanupSynced,
            ..
        })]
    ));
    lock.prune(context, &policy, false, &mut NoObserver)
        .unwrap();
}

#[test]
fn separate_installations_share_a_volume_lock_but_never_claim_each_others_files() {
    let test = TestEsp::new();
    let source = test.modules.join("kernel");
    fs::write(&source, b"identical kernel").unwrap();
    let publish = |directory: &str| {
        let dir = test.esp.join(directory);
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("limine.conf");
        fs::write(&config, "# initial\n").unwrap();
        let lock = LockedConfig::acquire(&test.esp, &config).unwrap();
        let artifact = lock
            .resolve_asset_collision(
                StagedArtifact::from_file(&source, machine(), &key(), AssetKind::Kernel).unwrap(),
            )
            .unwrap();
        let path = test.esp.join(artifact.relative_path());
        let next = document(&format!(
            "/Linux\nprotocol: linux\npath: {}\n",
            artifact.uri().unwrap()
        ));
        lock.publish(&lock.read().unwrap(), &next, &[artifact], &mut NoObserver)
            .unwrap();
        let state = layout::state(&test.esp, &dir);
        assert!(state.join(layout::INVENTORY).is_file());
        assert!(state.join(layout::BACKUPS).is_dir());
        lock.write_state("cmdline", Some(directory.as_bytes()))
            .unwrap();
        assert!(
            fs::File::open(test.esp.join(layout::STATE).join("lock"))
                .unwrap()
                .try_lock()
                .is_err()
        );
        (state, path)
    };
    let (a, first) = publish("EFI/limine");
    let (b, second) = publish("EFI/other");
    assert_ne!(a, b);
    assert_ne!(first, second);
    assert_eq!(fs::read(&first).unwrap(), fs::read(second).unwrap());
    assert_eq!(fs::read(a.join("machines/cmdline")).unwrap(), b"EFI/limine");
    fs::copy(a.join(layout::INVENTORY), b.join(layout::INVENTORY)).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    assert!(matches!(
        preview_prune(
            &test.esp,
            &test.esp.join("EFI/other/limine.conf"),
            context,
            &RetentionPolicy::default()
        ),
        Err(PublishError::RecoveryIdentity)
    ));
    assert!(first.exists());
}

#[test]
fn unindexed_pinned_backup_blocks_asset_cleanup() {
    let test = TestEsp::new();
    let lock = test.lock();
    let (asset, old) = asset_and_config(&test, b"pinned kernel");
    let path = test.esp.join(asset.relative_path());
    let initial = lock.read().unwrap();
    lock.publish(&initial, &old, &[asset], &mut NoObserver)
        .unwrap();
    let report = lock.publish(&old, &initial, &[], &mut NoObserver).unwrap();
    let backup = report.rollback_config.unwrap();
    let pinned = backup.parent().unwrap();
    fs::remove_file(pinned.parent().unwrap().join(".order.toml")).unwrap();
    let scope = ValidationScope::Single(UEFI);
    let resolver = disk(&test.esp, scope.targets());
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    let mut policy = RetentionPolicy::new(1, 0);
    policy.complete_inventory = true;
    policy.pinned_backups.push(pinned.to_owned());
    for preview in [true, false] {
        let report = lock
            .prune(context, &policy, preview, &mut NoObserver)
            .unwrap();
        assert!(report.assets.removed.is_empty());
        assert!(report.blockers.iter().any(|b| b.contains("pinned backup")));
        assert!(path.is_file() && backup.is_file());
    }
}

#[test]
fn configured_source_recovery_follows_divergence_and_resharing() {
    let test = TestEsp::new();
    let lock = test.lock();
    let a = test.modules.join("a");
    let b = test.modules.join("b");
    fs::write(&b, b"shared").unwrap();
    let stage = |path: &Path| {
        lock.resolve_asset_collision(
            StagedArtifact::configured(path, path, ConfiguredAssetRole::Kernel, None).unwrap(),
        )
        .unwrap()
    };
    for contents in ["shared", "changed", "shared"] {
        fs::write(&a, contents).unwrap();
        let first = stage(&b);
        let second = stage(&a);
        let candidate = document(&format!(
            "/B\nprotocol: linux\npath: {}\n/A\nprotocol: linux\npath: {}\n",
            first.uri().unwrap(),
            second.uri().unwrap()
        ));
        lock.publish(
            &lock.read().unwrap(),
            &candidate,
            &[first, second],
            &mut NoObserver,
        )
        .unwrap();
        fs::remove_file(&a).unwrap();
        let recovered = deployed_configured_asset(
            &test.esp,
            &test.config,
            None,
            &ValidationScope::Single(UEFI),
            &a,
            ConfiguredAssetRole::Kernel,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            recovered.as_ref().digest(),
            Some(hash_bytes(contents.as_bytes()))
        );
    }
}

#[test]
fn hook_reserves_early_initrds_against_disk_and_staged_settings_files() {
    use limine_bootsmith::manifest::ProducedInitrd;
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
        let mut options = HookOptions::new(group());
        options.configured_early_initrds.push((
            early.clone(),
            ProducedInitrd::Configured {
                path: early.clone(),
                origin: early,
            },
        ));
        let retention = RetentionPolicy::new(1, 1);
        let store = test._temp.path().join("producer");
        let request = HookRequest {
            inventory: &inventory,
            targets: HookTargets {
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
            run_hook_with_config(
                &lock,
                request,
                &mut [&mut builder],
                &mut NoObserver,
                PreparedHook {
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
                    Ok(HookCandidate {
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
            run_hook(&lock, request, &mut builder, &mut NoObserver).unwrap();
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
        run_hook(
            &lock,
            HookRequest {
                inventory,
                targets: HookTargets {
                    request,
                    unavailable: BTreeSet::new(),
                },
                options: &HookOptions::new(group()),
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
            Err(HookError::IncompleteInventory(_))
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
