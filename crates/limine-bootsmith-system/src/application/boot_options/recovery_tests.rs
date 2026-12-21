use crate::arch::{
    BuildRequest, BuildRunner, KernelInventory, RebuildRequest, UpdateOptions, UpdateRequest,
    UpdateTargets, run_update,
};
use limine_bootsmith_core::deployment::{
    BootMedium, DiskCoordinate, DiskResolver, EnrollmentRunner, LocalVolume, LockedConfig,
    NoObserver, PublicationMode, RetentionPolicy, UkiPolicy, enrolled_digest,
};
use limine_bootsmith_core::managed::{AdoptionPolicy, ManagedOrder};
use limine_bootsmith_core::manifest::{ManifestPublication, plan_produced_entries};
use limine_config::semantic::{DefaultEntry, ValidationScope};

use super::*;

const BOOT: &str = "71a90102-801d-4c63-8198-a42c18a02222";
const INSTALLER_ESP: &str = "627d4ea0-1493-41c0-ac77-aaf8706b9182";

fn efi(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let table = 200;
    let mut image = vec![0; table + 40 * sections.len()];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    image[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    image[0x46..0x48].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    image[0x54..0x56].copy_from_slice(&112u16.to_le_bytes());
    image[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
    image[0x9c] = 10;
    for (index, (name, data)) in sections.iter().enumerate() {
        let header = table + 40 * index;
        image[header..header + name.len()].copy_from_slice(name.as_bytes());
        for offset in [header + 8, header + 16] {
            image[offset..offset + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        }
        let start = (image.len() as u32).to_le_bytes();
        image[header + 20..header + 24].copy_from_slice(&start);
        image.extend_from_slice(data);
    }
    image
}

fn uki(metadata: &[u8]) -> Vec<u8> {
    efi(&[(".linux", b"kernel"), (".osrel", metadata)])
}

fn registration(id: u8, partition: &str, file: &str) -> firmware::LoadOption {
    firmware::LoadOption {
        active: true,
        description: "CachyOS Recovery".into(),
        device_path: vec![id],
        optional_data: Vec::new(),
        partition: partition.into(),
        partition_number: 1,
        file: file.into(),
    }
}

struct TestEsp {
    temp: tempfile::TempDir,
    boot: PathBuf,
    installer: PathBuf,
    resolver: DiskResolver,
    scope: ValidationScope,
    group: ManagedGroup,
}

impl TestEsp {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().join("esp");
        let installer = temp.path().join("package-esp");
        let boot_coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
        let installer_coordinate = DiskCoordinate::new(false, 1, 2).unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let mut resolver = DiskResolver::new();
        for root in [&boot, &installer] {
            fs::create_dir_all(root.join(ADDON).parent().unwrap()).unwrap();
        }
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: boot_coordinate,
                    config: boot_coordinate,
                },
                [
                    LocalVolume::new(boot_coordinate, &boot)
                        .unwrap()
                        .with_guid(BOOT.parse().unwrap()),
                    LocalVolume::new(installer_coordinate, &installer)
                        .unwrap()
                        .with_guid(INSTALLER_ESP.parse().unwrap()),
                ],
            )
            .unwrap();
        let group = ManagedGroup::new(
            "1234567890abcdef1234567890abcdef".parse().unwrap(),
            EntryTitle::new("CachyOS").unwrap(),
        )
        .unwrap();
        Self {
            temp,
            boot,
            installer,
            resolver,
            scope: ValidationScope::Single(target),
            group,
        }
    }

    fn context(&self) -> DeploymentContext<'_> {
        DeploymentContext {
            scope: &self.scope,
            resolver: &self.resolver,
        }
    }

    fn esp(&self) -> RecoveryEsp {
        RecoveryEsp {
            root: self.installer.clone(),
            partition: Some(INSTALLER_ESP.into()),
        }
    }

    fn inputs(&self, options: Vec<firmware::LoadOption>) -> DiscoveryInputs {
        DiscoveryInputs {
            os: true,
            recovery: true,
            esps: [
                (BOOT.into(), self.boot.clone()),
                (INSTALLER_ESP.into(), self.installer.clone()),
            ]
            .into(),
            inventory: Some("cachyos-recovery\n".into()),
            recovery_esp: Some(Ok(self.esp())),
            firmware: options,
            require_bindings: false,
        }
    }

    fn discover(
        &self,
        current: &Document,
        options: &mut UpdateOptions,
        input: DiscoveryInputs,
    ) -> Discovery {
        let result = Discovery::plan(
            current,
            self.context(),
            &self.boot,
            None,
            &options.group,
            options.command_line.as_ref(),
            input,
        )
        .unwrap();
        options.additional_entries.clone_from(&result.batches);
        result
    }
}

fn candidate(current: &Document, fixture: &TestEsp, options: &UpdateOptions) -> Outcome<Document> {
    Ok(plan_produced_entries(
        current,
        &fixture.scope,
        options.additional_entries.iter().map(|batch| {
            (
                &batch.group,
                batch.entries.as_slice(),
                batch.removals.as_slice(),
            )
        }),
        &options.menu_update,
        &[],
    )?
    .candidate()
    .clone())
}

struct Enroll;

impl EnrollmentRunner for Enroll {
    fn prepare(&mut self, path: &Path, hash: Blake2bDigest) -> io::Result<()> {
        fs::write(path, format!("++CONFIG_B2SUM_SIGNATURE++{hash}"))
    }
}

impl BuildRunner for Enroll {
    fn build(&mut self, _: &BuildRequest<'_>) -> io::Result<()> {
        panic!("no kernels to build in this fixture")
    }
}

#[test]
fn signed_refresh_publishes_one_recovery_entry_by_package_reference() {
    let fixture = TestEsp::new();
    let package_uki = uki(b"ID=cachyos\nIMAGE_ID=\"cachyos-recovery\"\n");
    let addon = efi(&[(".cmdline", b"root=UUID=fixture")]);
    fs::write(fixture.installer.join(RECOVERY), &package_uki).unwrap();
    fs::write(fixture.installer.join(ADDON), &addon).unwrap();
    fs::write(fixture.boot.join(RECOVERY), &package_uki).unwrap();
    fs::write(fixture.boot.join(ADDON), &addon).unwrap();
    fs::write(
        fixture.boot.join("renamed.efi"),
        uki(b"IMAGE_ID=cachyos-recovery\nIMAGE_VERSION=old\n"),
    )
    .unwrap();
    fs::write(
        fixture.boot.join("vendor.efi"),
        uki(b"PRETTY_NAME=\"CachyOS Recovery\"\nIMAGE_ID=vendor\n"),
    )
    .unwrap();
    fs::write(fixture.boot.join("vmlinuz"), b"linux").unwrap();

    let registrations = || {
        vec![
            registration(1, INSTALLER_ESP, RECOVERY),
            registration(2, INSTALLER_ESP, "efi/linux/CACHYOS-RECOVERY.EFI"),
            registration(3, BOOT, "renamed.efi"),
            registration(4, BOOT, "vendor.efi"),
            registration(5, BOOT, RECOVERY),
        ]
    };
    let original = format!(
        "default_entry: CachyOS/CachyOS kernel\n/+CachyOS\n#@bootsmith group {}\n\
        //CachyOS kernel\n#@bootsmith entry linux-cachyos\nprotocol: linux\npath: boot():/vmlinuz#{}\n",
        fixture.group.machine(),
        hash_bytes(b"linux"),
    );
    let current = Document::parse(&original).unwrap();
    let update_options = || {
        let mut hook = UpdateOptions::new(fixture.group.clone());
        hook.menu_update.ordering = ManagedOrder::BootOrder(vec![RECOVERY_KEY.into()]);
        hook
    };
    let mut hook = update_options();
    let discovery = fixture.discover(&current, &mut hook, fixture.inputs(registrations()));
    assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
    assert!(
        discovery
            .batches
            .iter()
            .all(|batch| batch.removals.is_empty())
    );
    assert_eq!(
        discovery
            .batches
            .iter()
            .map(|batch| batch.entries.len())
            .sum::<usize>(),
        2
    );

    let config = fixture.boot.join("limine.conf");
    let binary = fixture.boot.join("limine_x64.efi");
    fs::write(&config, &original).unwrap();
    fs::write(
        &binary,
        format!(
            "++CONFIG_B2SUM_SIGNATURE++{}",
            hash_bytes(original.as_bytes())
        ),
    )
    .unwrap();
    let store = fixture.temp.path().join("producer");
    let lock = LockedConfig::acquire(&fixture.boot, &config).unwrap();
    let retention = RetentionPolicy::new(1, 1);
    let inventory = KernelInventory::authoritative([]).unwrap();
    let publish = |hook: &UpdateOptions| {
        let mut signer = Enroll;
        run_update(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: hook,
                deployment: ManifestPublication {
                    context: fixture.context(),
                    mode: PublicationMode::Enrolled {
                        binary: &binary,
                        runner: &mut signer,
                    },
                    minimum_free_bytes: 1,
                },
                retention: &retention,
                producer_directory: &store,
            },
            &mut Enroll,
            &mut NoObserver,
        )
        .unwrap()
    };
    assert!(publish(&hook).publication.config_changed);
    let published = lock.read().unwrap();
    let text = published.to_string();
    assert_eq!(
        enrolled_digest(&fs::read(&binary).unwrap()).unwrap(),
        hash_bytes(text.as_bytes())
    );
    assert!(text.contains(&format!(
        "guid({INSTALLER_ESP}):/{RECOVERY}#{}",
        hash_bytes(&package_uki)
    )));
    assert!(text.contains(&format!(
        "guid({INSTALLER_ESP}):/{ADDON}#{}",
        hash_bytes(&addon)
    )));
    assert!(text.contains(":/vendor.efi#"));
    assert!(!text.contains(":/renamed.efi"));
    assert_eq!(
        text.matches("#@bootsmith entry cachyos-recovery").count(),
        1
    );
    assert!(text.find("//CachyOS kernel").unwrap() < text.find("//CachyOS Recovery").unwrap());
    let view = published.semantic(fixture.scope.targets()[0]).unwrap();
    assert!(
        matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == "CachyOS kernel")
    );

    let mut refresh = update_options();
    fixture.discover(&published, &mut refresh, fixture.inputs(registrations()));
    assert!(!publish(&refresh).publication.config_changed);
    assert_eq!(lock.read().unwrap().to_string(), text);

    let new_addon = efi(&[(".cmdline", b"root=UUID=updated")]);
    fs::write(fixture.installer.join(ADDON), &new_addon).unwrap();
    fixture.discover(&published, &mut refresh, fixture.inputs(registrations()));
    assert!(publish(&refresh).publication.config_changed);
    let upgraded = lock.read().unwrap().to_string();
    assert_eq!(
        upgraded,
        text.replace(
            &hash_bytes(&addon).to_string(),
            &hash_bytes(&new_addon).to_string()
        )
    );
    for root in [&fixture.boot, &fixture.installer] {
        let files = fs::read_dir(root.join("EFI/Linux"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(fs::read(root.join(RECOVERY)).unwrap(), package_uki);
        let expected = if root == &fixture.installer {
            &new_addon
        } else {
            &addon
        };
        assert_eq!(&fs::read(root.join(ADDON)).unwrap(), expected);
    }
    // Package references are planned directly and leave no stored generation.
    let contents = fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(contents, [".bootsmith-work"]);
}

#[test]
fn missing_installer_components_remove_managed_recovery_without_using_a_staged_bundle() {
    let fixture = TestEsp::new();
    let image = uki(b"IMAGE_ID=cachyos-recovery\n");
    let addon = efi(&[(".cmdline", b"root=UUID=fixture")]);
    fs::write(fixture.boot.join(RECOVERY), &image).unwrap();
    fs::write(fixture.boot.join(ADDON), &addon).unwrap();
    let current = Document::parse(&format!(
        "/+CachyOS\n#@bootsmith group {}\n\
        //CachyOS Recovery\n#@bootsmith entry cachyos-recovery\nprotocol: efi\npath: guid({INSTALLER_ESP}):/{RECOVERY}#{}\n",
        fixture.group.machine(), hash_bytes(&image),
    )).unwrap();
    for (missing, present, bytes) in [(RECOVERY, ADDON, &addon), (ADDON, RECOVERY, &image)] {
        if fixture.installer.join(missing).exists() {
            fs::remove_file(fixture.installer.join(missing)).unwrap();
        }
        fs::write(fixture.installer.join(present), bytes).unwrap();
        let mut hook = UpdateOptions::new(fixture.group.clone());
        let discovered = fixture.discover(
            &current,
            &mut hook,
            fixture.inputs(vec![registration(1, BOOT, RECOVERY)]),
        );
        assert_eq!(discovered.warnings.len(), 1);
        assert!(discovered.warnings[0].contains(&format!(
            "is missing {}",
            fixture.installer.join(missing).display()
        )));
        assert!(
            discovered
                .batches
                .iter()
                .all(|batch| batch.entries.is_empty())
        );
        assert_eq!(
            discovered
                .batches
                .iter()
                .map(|batch| batch.removals.len())
                .sum::<usize>(),
            1
        );
        let cleaned = candidate(&current, &fixture, &hook).unwrap().to_string();
        assert!(cleaned.trim().is_empty(), "{cleaned}");
    }
}

#[test]
fn recovery_identification_uses_an_exact_uki_field() {
    for (metadata, expected) in [
        (b"IMAGE_ID='cachyos-recovery'\r\n\0".as_slice(), true),
        (b"PRETTY_NAME=\"CachyOS Recovery\"\n", false),
        (b"IMAGE_ID=cachyos-recovery-copy\n", false),
        (b"NOT_IMAGE_ID=cachyos-recovery\n", false),
        (b"IMAGE_ID=cachyos-recovery\nIMAGE_ID=another\n", false),
    ] {
        assert_eq!(
            is_recovery_image(&EfiImage::parse(&uki(metadata)).unwrap()),
            expected
        );
    }
}

#[test]
fn recovery_refresh_uses_its_managed_identity() {
    let fixture = TestEsp::new();
    let image = uki(b"IMAGE_ID=cachyos-recovery\n");
    fs::write(fixture.installer.join(RECOVERY), &image).unwrap();
    fs::write(
        fixture.installer.join(ADDON),
        efi(&[(".cmdline", b"root=UUID=fixture")]),
    )
    .unwrap();
    let other = discovered_os_group(&fixture.group).unwrap();
    let current = Document::parse(&format!(
        "/+CachyOS\n#@bootsmith group {}\n\
        //CachyOS Recovery\nprotocol: efi\npath: boot():/manual.efi\n\
        /+Other operating systems\n#@bootsmith group {}\n\
        //Prior import\n#@bootsmith entry firmware-0123456789abcdef0123456789abcdef\n\
        protocol: efi\npath: guid({INSTALLER_ESP}):/{RECOVERY}#{}\n",
        fixture.group.machine(),
        other.machine(),
        hash_bytes(&image)
    ))
    .unwrap();
    let mut hook = UpdateOptions::new(fixture.group.clone());
    hook.menu_update.adoption = AdoptionPolicy::UniqueLegacyTitle;
    fixture.discover(
        &current,
        &mut hook,
        fixture.inputs(vec![registration(1, INSTALLER_ESP, RECOVERY)]),
    );
    let planned = candidate(&current, &fixture, &hook).unwrap().to_string();
    assert!(planned.contains("//CachyOS Recovery\nprotocol: efi\npath: boot():/manual.efi\n"));
    assert!(planned.contains("#@bootsmith entry firmware-0123456789abcdef0123456789abcdef"));
    assert_eq!(
        planned
            .matches("#@bootsmith entry cachyos-recovery")
            .count(),
        1
    );
}

#[test]
fn existing_manual_chainload_of_package_image_suppresses_automatic_entry() {
    let fixture = TestEsp::new();
    let image = uki(b"IMAGE_ID=cachyos-recovery\n");
    fs::write(fixture.installer.join(RECOVERY), &image).unwrap();
    fs::write(fixture.boot.join(RECOVERY), &image).unwrap();
    fs::write(
        fixture.installer.join(ADDON),
        efi(&[(".cmdline", b"root=UUID=fixture")]),
    )
    .unwrap();

    let mut hook = UpdateOptions::new(fixture.group.clone());
    let source =
        format!("/Existing Recovery\nprotocol: efi\npath: guid({INSTALLER_ESP}):/{RECOVERY}\n");
    let current = Document::parse(&source).unwrap();
    let found = fixture.discover(
        &current,
        &mut hook,
        fixture.inputs(vec![registration(1, INSTALLER_ESP, RECOVERY)]),
    );
    assert!(found.batches.is_empty());
    assert_eq!(
        candidate(&current, &fixture, &hook).unwrap().to_string(),
        source
    );

    let different_esp = source.replace(INSTALLER_ESP, BOOT);
    let current = Document::parse(&different_esp).unwrap();
    fixture.discover(&current, &mut hook, fixture.inputs(Vec::new()));
    let planned = candidate(&current, &fixture, &hook).unwrap().to_string();
    assert!(planned.contains(&different_esp));
    assert!(planned.contains("#@bootsmith entry cachyos-recovery"));
}

#[test]
fn secure_boot_requires_signature_tables_on_both_package_files() {
    let mut fixture = TestEsp::new();
    fixture.resolver.set_uki_policy(UkiPolicy {
        secure_boot: Some(true),
        ..UkiPolicy::default()
    });
    fs::write(
        fixture.installer.join(RECOVERY),
        uki(b"IMAGE_ID=cachyos-recovery\n"),
    )
    .unwrap();
    fs::write(
        fixture.installer.join(ADDON),
        efi(&[(".cmdline", b"root=UUID=fixture")]),
    )
    .unwrap();
    let mut warnings = Vec::new();
    assert!(matches!(
        fixture
            .esp()
            .entry(
                &Document::parse("").unwrap(),
                &fixture.group,
                &fixture.boot,
                fixture.context(),
                fixture.scope.targets(),
                &mut warnings
            )
            .unwrap(),
        RecoveryUpdate::Omit
    ));
    assert!(warnings[0].contains("requires signatures on the UKI and root.addon.efi"));
}

#[test]
fn recovery_and_external_os_scans_are_independent() {
    let fixture = TestEsp::new();
    fs::write(
        fixture.installer.join(RECOVERY),
        uki(b"IMAGE_ID=cachyos-recovery\n"),
    )
    .unwrap();
    fs::write(
        fixture.installer.join(ADDON),
        efi(&[(".cmdline", b"root=UUID=fixture")]),
    )
    .unwrap();
    fs::write(fixture.boot.join("vendor.efi"), uki(b"IMAGE_ID=vendor\n")).unwrap();
    for os in [true, false] {
        for recovery in [true, false] {
            let mut input = fixture.inputs(vec![registration(1, BOOT, "vendor.efi")]);
            input.os = os;
            input.recovery = recovery;
            let mut options = UpdateOptions::new(fixture.group.clone());
            let found = fixture.discover(&Document::parse("").unwrap(), &mut options, input);
            assert_eq!(found.batches.len(), usize::from(os) + usize::from(recovery));
        }
    }
}
