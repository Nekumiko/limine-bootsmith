use limine_bootsmith_core::managed::*;
use limine_config::semantic::*;
use limine_config::{Document, EntryTitle};

const UEFI: BootTarget =
    BootTarget::new(Firmware::Uefi, Architecture::X86_64, Architecture::X86_64);
const BIOS: BootTarget = BootTarget::new(Firmware::Bios, Architecture::X86_64, Architecture::Ia32);
const MACHINE: &str = "1234567890abcdef1234567890abcdef";

fn text(source: &str) -> Document {
    Document::parse(source).unwrap()
}
fn group(name: &str) -> ManagedGroup {
    ManagedGroup::new(MACHINE.parse().unwrap(), EntryTitle::new(name).unwrap()).unwrap()
}
fn key(base: &str, variant: BootVariant) -> KernelKey {
    KernelKey::new(base.parse().unwrap(), variant)
}

fn linux(title: &str, file: &str, initrds: &[&str], command: Option<&str>) -> EntrySpec {
    let spec = LinuxSpec::new(file.parse().unwrap())
        .with_initrds(initrds.iter().map(|path| path.parse().unwrap()));
    let spec = command.map_or_else(
        || spec.clone(),
        |value| spec.clone().with_command_line(value.parse().unwrap()),
    );
    EntrySpec::new(EntryTitle::new(title).unwrap(), spec).unwrap()
}

fn efi(title: &str) -> EntrySpec {
    EntrySpec::new(
        EntryTitle::new(title).unwrap(),
        EfiChainloadSpec::new("boot():/EFI/Linux/arch.efi".parse().unwrap()),
    )
    .unwrap()
}

#[test]
fn generates_a_group_linux_fallback_and_uki_and_replays_identical_bytes() {
    let current = text("/Manual\r\n  protocol: other\r\n  # kept\r\n");
    let group = group("Arch");
    let initrds = ["boot():/early", "boot():/generated"];
    let updates = ManagedChanges::new()
        .upsert(ManagedEntry::new(
            group.clone(),
            key("pkgbase-hex-6c696e75782b6465627567", BootVariant::Normal),
            linux("Debug", "boot():/vmlinuz", &initrds, Some("root=foo")),
        ))
        .upsert(ManagedEntry::new(
            group.clone(),
            key("pkgbase-hex-6c696e75782b6465627567", BootVariant::Fallback),
            linux("Debug recovery", "boot():/vmlinuz", &initrds, None),
        ))
        .upsert(ManagedEntry::new(
            group.clone(),
            key("linux-lts", BootVariant::Normal),
            efi("Unified"),
        ));
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let policy = MenuUpdatePolicy::default();
    let plan = plan_menu_update(&current, &scope, &updates, &policy).unwrap();
    assert!(
        plan.summary()
            .entries
            .iter()
            .all(|change| change.kind == ChangeKind::Inserted)
    );
    let updated = plan.apply(&current).unwrap();
    let bytes = updated.to_string();
    assert!(bytes.starts_with("/Manual\r\n  protocol: other\r\n"));
    assert!(bytes.contains("  # kept\r\n"));
    assert!(bytes.contains("#@bootsmith entry pkgbase-hex-6c696e75782b6465627567 fallback"));
    assert!(bytes.contains("module_path: boot():/early\r\n"));
    let reloaded = text(&bytes);
    let replay = plan_menu_update(&reloaded, &scope, &updates, &policy).unwrap();
    assert_eq!(replay.apply(&reloaded).unwrap().to_string(), bytes);
    assert!(
        replay
            .summary()
            .entries
            .iter()
            .all(|change| change.kind == ChangeKind::AlreadyCurrent)
    );
    assert!(matches!(
        plan.apply(&reloaded),
        Err(ManagedError::Semantic(SemanticEditError::StaleRevision))
    ));

    let removed = ManagedChanges::new()
        .remove(
            group.clone(),
            key("pkgbase-hex-6c696e75782b6465627567", BootVariant::Normal),
        )
        .remove(
            group,
            key("pkgbase-hex-6c696e75782b6465627567", BootVariant::Fallback),
        );
    let updated = plan_menu_update(&reloaded, &scope, &removed, &policy)
        .unwrap()
        .apply(&reloaded)
        .unwrap();
    let view = updated.semantic(UEFI).unwrap();
    assert_eq!(
        view.entries().map(EntryRef::title).collect::<Vec<_>>(),
        ["Manual", "Arch", "Unified"]
    );
}

#[test]
fn partial_keep_set_clear_and_complete_spec_follow_aliases() {
    let current = text(include_str!("fixtures/semantic/legacy-entry-tool.conf"));
    let group = group("Arch Linux (new settings)");
    let kernel = key("linux", BootVariant::Normal);
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let policy = MenuUpdatePolicy::default();
    let patch = |patch| ManagedChanges::new().patch(group.clone(), kernel.clone(), patch);
    let input = patch(EntryPatch {
        boot: BootPatch::ReplaceFile("boot():/new-vmlinuz".parse().unwrap()),
        ..EntryPatch::default()
    });
    let updated = plan_menu_update(&current, &scope, &input, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    let bytes = updated.to_string();
    assert!(bytes.contains("kernel_path: boot():/new-vmlinuz"));
    assert!(bytes.contains("kernel_cmdline: root=UUID=example rw"));
    assert!(bytes.contains("//Personal title"));
    assert!(bytes.contains("local-option: handwritten"));
    assert!(bytes.contains("//Manual firmware shell"));
    assert!(bytes.contains("default_entry: Arch Linux/Personal title"));
    let with_duplicate = text(&bytes.replace(
        "kernel_cmdline: root=UUID=example rw",
        "kernel_cmdline: root=UUID=example rw\n        cmdline: shadow",
    ));
    let set = patch(EntryPatch {
        command_line: FieldPatch::Set("quiet".parse().unwrap()),
        ..EntryPatch::default()
    });
    let updated = plan_menu_update(&with_duplicate, &scope, &set, &policy)
        .unwrap()
        .apply(&with_duplicate)
        .unwrap();
    assert!(
        updated
            .to_string()
            .contains("kernel_cmdline: quiet\n        cmdline: shadow")
    );
    let clear = patch(EntryPatch {
        command_line: FieldPatch::Clear,
        ..EntryPatch::default()
    });
    let cleared = plan_menu_update(&updated, &scope, &clear, &policy)
        .unwrap()
        .apply(&updated)
        .unwrap();
    assert!(!cleared.to_string().contains("cmdline:"));

    let updates = ManagedChanges::new().upsert(ManagedEntry::new(
        group,
        kernel,
        linux("Generated title", "boot():/new-vmlinuz", &[], None),
    ));
    let updated = plan_menu_update(&updated, &scope, &updates, &policy)
        .unwrap()
        .apply(&updated)
        .unwrap();
    assert!(!updated.to_string().contains("cmdline:"));
    assert!(!updated.to_string().contains("module_path:"));
    assert!(updated.to_string().contains("//Personal title"));
}

#[test]
fn linux_to_uki_updates_required_roles_atomically_and_preserves_unowned_text() {
    let current = text(include_str!("fixtures/semantic/legacy-entry-tool.conf"));
    let updates = ManagedChanges::new().upsert(ManagedEntry::new(
        group("Arch Linux"),
        key("linux", BootVariant::Normal),
        efi("Generated UKI title"),
    ));
    // The old leaf became EFI-only. A shared default pointing to it cannot be preserved on BIOS.
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    assert!(matches!(
        plan_menu_update(&current, &scope, &updates, &MenuUpdatePolicy::default()),
        Err(ManagedError::Semantic(SemanticEditError::Conflict { .. }))
    ));
    let scope = ValidationScope::Single(UEFI);
    let updated = plan_menu_update(&current, &scope, &updates, &MenuUpdatePolicy::default())
        .unwrap()
        .apply(&current)
        .unwrap();
    let result = updated.to_string();
    assert!(result.contains("protocol: efi\n"));
    assert!(result.contains("        path: boot():/EFI/Linux/arch.efi"));
    assert!(!result.contains("kernel_path:"));
    assert!(!result.contains("module_path:"));
    assert!(result.contains("comment: Kernel version: 6.18.1-arch1-1"));
    assert!(result.contains("local-option: handwritten"));
    let view = updated.semantic(UEFI).unwrap();
    assert!(
        matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == "Personal title" && entry.kind() == EntryKind::EfiChainload)
    );
}

#[test]
fn checks_menu_id_collisions_in_requests_and_existing_entries() {
    let group = group("Arch");
    let scope = ValidationScope::Single(UEFI);
    let normal = key("linux-fallback", BootVariant::Normal);
    let fallback = key("linux", BootVariant::Fallback);
    assert_eq!(normal.menu_id(), fallback.menu_id());
    let mut changes = ManagedChanges::new().remove(group.clone(), normal);
    changes.add_installed(group.machine(), fallback);
    assert!(matches!(
        plan_menu_update(&text(""), &scope, &changes, &MenuUpdatePolicy::default()),
        Err(ManagedError::Collision { .. })
    ));

    let fallback = key("linux", BootVariant::Fallback);
    let existing = text(&format!(
        "/+Arch\n#@bootsmith group {MACHINE}\n//Legacy\n#@bootsmith entry {}\nprotocol: linux\npath: boot():/legacy\n",
        fallback.menu_id()
    ));
    let changes = ManagedChanges::new().remove(group, fallback);
    assert!(
        matches!(plan_menu_update(&existing, &scope, &changes, &MenuUpdatePolicy::default()), Err(ManagedError::Collision { origins, .. }) if origins.len() == 1)
    );
}

#[test]
fn legacy_title_adoption_is_explicit_and_ambiguous_titles_report_origins() {
    let source = "/+Arch\n//linux\nprotocol: linux\npath: boot():/old";
    let updates = ManagedChanges::new().upsert(ManagedEntry::new(
        group("Arch"),
        key("linux", BootVariant::Normal),
        linux("linux", "boot():/new", &[], None),
    ));
    let current = text(source);
    let policy = MenuUpdatePolicy {
        adoption: AdoptionPolicy::UniqueLegacyTitle,
        ..MenuUpdatePolicy::default()
    };
    let scope = ValidationScope::Single(UEFI);
    let updated = plan_menu_update(&current, &scope, &updates, &policy)
        .unwrap()
        .apply(&current)
        .unwrap()
        .to_string();
    assert_eq!(updated.matches("/+Arch").count(), 1);
    assert!(updated.contains("#@bootsmith entry linux"));
    assert!(updated.contains(&format!("#@bootsmith group {MACHINE}")));
    let duplicate = text(&format!(
        "{source}\n//linux\nprotocol: linux\npath: boot():/other\n"
    ));
    assert!(
        matches!(plan_menu_update(&duplicate, &scope, &updates, &policy), Err(ManagedError::Ambiguous { origins, .. }) if origins.len() == 2)
    );
}

#[test]
fn configured_order_is_stable_and_preserves_default_and_manual_slot() {
    let source = include_str!("fixtures/semantic/legacy-limine-tool.conf").replace(
        "    //linux-zen-fallback",
        concat!(
            "    //Manual\n        protocol: linux\n        path: boot():/manual\n",
            "    //linux-zen-fallback",
        ),
    );
    let current = text(&source);
    let group = group("Arch");
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let changes = ManagedChanges::new().upsert(ManagedEntry::new(
        group,
        key("linux-lts", BootVariant::Normal),
        linux("lts", "boot():/lts", &[], None),
    ));
    let policy = MenuUpdatePolicy {
        ordering: ManagedOrder::BootOrder(vec!["linux-lts".into(), "*".into()]),
        ..MenuUpdatePolicy::default()
    };
    let updated = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    for &target in scope.targets() {
        let view = updated.semantic(target).unwrap();
        assert_eq!(
            view.entries().map(EntryRef::title).collect::<Vec<_>>(),
            ["Arch", "lts", "Manual", "linux-zen", "linux-zen-fallback"]
        );
        assert!(
            matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == "linux-zen")
        );
    }
    let reloaded = text(&updated.to_string());
    let replay = plan_menu_update(&reloaded, &scope, &changes, &policy)
        .unwrap()
        .apply(&reloaded)
        .unwrap();
    assert_eq!(replay.to_string(), reloaded.to_string());
}

#[test]
fn recovery_order_preserves_manual_slots_across_refreshes() {
    let current = text(&format!(
        "/+CachyOS\n#@bootsmith group {MACHINE}\n\
        //Linux\n#@bootsmith entry linux\nprotocol: linux\npath: boot():/linux\n\
        //Linux LTS\n#@bootsmith entry linux-lts\nprotocol: linux\npath: boot():/lts\n\
        //Manual EFI\nprotocol: efi\npath: boot():/manual.efi\n"
    ));
    let changes = ManagedChanges::new().upsert(ManagedEntry::new(
        group("CachyOS"),
        key("cachyos-recovery", BootVariant::Normal),
        efi("CachyOS Recovery"),
    ));
    let policy = MenuUpdatePolicy {
        ordering: ManagedOrder::BootOrder(vec!["cachyos-recovery".into(), "*".into()]),
        ..MenuUpdatePolicy::default()
    };
    let scope = ValidationScope::Single(UEFI);
    let published = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    let view = published.semantic(UEFI).unwrap();
    assert!(matches!(view.default_entry(), DefaultEntry::Absent));
    let group = view.roots().next().unwrap();
    assert_eq!(
        group.children().map(EntryRef::title).collect::<Vec<_>>(),
        ["Linux", "Linux LTS", "Manual EFI", "CachyOS Recovery"]
    );
    let replay = plan_menu_update(&published, &scope, &changes, &policy).unwrap();
    assert!(replay.summary().implicit_default_changed.is_empty());
    assert_eq!(
        replay.apply(&published).unwrap().to_string(),
        published.to_string()
    );
}

#[test]
fn a_batch_cannot_adopt_one_authored_group_for_two_owners() {
    let current = text("/+Arch\n//Existing\nprotocol: linux\npath: boot():/existing\n");
    let second = ManagedGroup::new(
        "4321567890abcdef1234567890abcdef".parse().unwrap(),
        EntryTitle::new("Arch").unwrap(),
    )
    .unwrap();
    let changes = ManagedChanges::new()
        .upsert(ManagedEntry::new(
            group("Arch"),
            key("one", BootVariant::Normal),
            linux("One", "boot():/one", &[], None),
        ))
        .upsert(ManagedEntry::new(
            second,
            key("two", BootVariant::Normal),
            linux("Two", "boot():/two", &[], None),
        ));
    let policy = MenuUpdatePolicy {
        adoption: AdoptionPolicy::UniqueLegacyTitle,
        ..MenuUpdatePolicy::default()
    };
    assert!(
        matches!(plan_menu_update(&current, &ValidationScope::Single(UEFI), &changes, &policy),
        Err(ManagedError::GroupClaim { origin, .. }) if u32::from(origin.line.start()) == 0)
    );
    assert!(!current.to_string().contains("#@bootsmith group "));
}

#[test]
fn moves_the_discovered_group_to_the_end_on_creation_and_update() {
    let other = ManagedGroup::new(
        "0123456789abcdef0123456789abcdef".parse().unwrap(),
        EntryTitle::new("Other operating systems").unwrap(),
    )
    .unwrap()
    .with_priority(51);
    let changes = ManagedChanges::new()
        .upsert(ManagedEntry::new(
            group("Arch").with_priority(51),
            key("linux", BootVariant::Normal),
            linux("Linux", "boot():/linux", &[], None),
        ))
        .upsert(ManagedEntry::new(
            other.clone(),
            key("windows", BootVariant::Normal),
            efi("Windows"),
        ));
    let scope = ValidationScope::Single(UEFI);
    let original =
        text("/Manual\ncomment: Manual firmware\nprotocol: efi\npath: boot():/manual.efi\n");
    let misplaced = plan_menu_update(&original, &scope, &changes, &MenuUpdatePolicy::default())
        .unwrap()
        .apply(&original)
        .unwrap();
    let policy = MenuUpdatePolicy {
        trailing_group: Some(other.machine()),
        ..MenuUpdatePolicy::default()
    };
    let created = plan_menu_update(&original, &scope, &changes, &policy)
        .unwrap()
        .apply(&original)
        .unwrap();
    let migrated = plan_menu_update(&misplaced, &scope, &ManagedChanges::new(), &policy).unwrap();
    assert_eq!(migrated.summary().implicit_default_changed, [UEFI]);
    let migrated = migrated.apply(&misplaced).unwrap();
    assert_eq!(migrated.to_string(), created.to_string());
    let view = migrated.semantic(UEFI).unwrap();
    assert_eq!(
        view.roots().map(EntryRef::title).collect::<Vec<_>>(),
        ["Arch", "Manual", "Other operating systems"]
    );
    assert!(matches!(view.default_entry(), DefaultEntry::Absent));

    let repeated = plan_menu_update(&migrated, &scope, &changes, &policy)
        .unwrap()
        .apply(&migrated)
        .unwrap();
    assert_eq!(repeated.to_string(), migrated.to_string());
}

#[test]
fn leaves_a_discovered_group_with_a_macro_generated_header_in_place() {
    let other = "0123456789abcdef0123456789abcdef";
    let current = text(&format!(
        "${{OTHER}}=/+Other operating systems\n${{OTHER}}\n#@bootsmith group {other}\n\
         //Windows\nprotocol: efi\npath: boot():/windows.efi\n\
         /Manual\nprotocol: efi\npath: boot():/manual.efi\n"
    ));
    let scope = ValidationScope::Single(UEFI);
    let changes = ManagedChanges::new().upsert(ManagedEntry::new(
        group("Arch"),
        key("linux", BootVariant::Normal),
        linux("Linux", "boot():/linux", &[], None),
    ));
    let mut policy = MenuUpdatePolicy {
        order_groups_by_priority: true,
        format_entries: true,
        ..MenuUpdatePolicy::default()
    };
    let baseline = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    policy.trailing_group = Some(other.parse().unwrap());
    let updated = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    assert_eq!(updated.to_string(), baseline.to_string());
    assert!(
        updated
            .to_string()
            .contains("\n${OTHER}\n#@bootsmith group ")
    );
    assert!(updated.to_string().contains("//Windows\nprotocol: efi\n"));
    assert!(updated.to_string().contains("path: boot():/linux"));
}

#[test]
fn group_order_reorders_groups_in_place_around_manual_boot_entries() {
    let other = "22222222222222222222222222222222";
    let current = text(&format!(
        "default_entry: Manual\n/+Arch\n#@bootsmith group {MACHINE}\n//Linux\nprotocol: linux\npath: boot():/linux\n/Manual\nprotocol: efi\npath: boot():/manual.efi\n/+Other\n#@bootsmith group {other}\n//Windows\nprotocol: efi\npath: boot():/windows.efi\n"
    ));
    let scope = ValidationScope::Single(UEFI);
    let policy = MenuUpdatePolicy {
        group_order: vec!["Other".into(), "Arch".into()],
        trailing_group: Some(other.parse().unwrap()),
        ..MenuUpdatePolicy::default()
    };
    let changes = ManagedChanges::new();
    let updated = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    let view = updated.semantic(UEFI).unwrap();
    assert_eq!(
        view.roots().map(EntryRef::title).collect::<Vec<_>>(),
        ["Other", "Manual", "Arch"]
    );
    assert!(
        matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. }
            if entry.title() == "Manual")
    );
}

#[test]
fn default_group_order_uses_priority_and_keeps_discovered_entries_last() {
    let low = "22222222222222222222222222222222";
    let other = "0123456789abcdef0123456789abcdef";
    let current = text(&format!(
        "/+Low\n#@bootsmith group {low} priority=5\n//Linux\nprotocol: linux\npath: boot():/low\n\
         /Manual\nprotocol: efi\npath: boot():/manual.efi\n\
         /+Arch\n#@bootsmith group {MACHINE}\n//Linux\nprotocol: linux\npath: boot():/arch\n\
         /+Other\n#@bootsmith group {other} priority=100\n//Windows\nprotocol: efi\npath: boot():/windows.efi\n"
    ));
    let scope = ValidationScope::Single(UEFI);
    let mut policy = MenuUpdatePolicy {
        order_groups_by_priority: true,
        trailing_group: Some(other.parse().unwrap()),
        ..MenuUpdatePolicy::default()
    };
    let changes = ManagedChanges::new();
    let sorted = plan_menu_update(&current, &scope, &changes, &policy)
        .unwrap()
        .apply(&current)
        .unwrap();
    assert_eq!(
        sorted
            .semantic(UEFI)
            .unwrap()
            .roots()
            .map(EntryRef::title)
            .collect::<Vec<_>>(),
        ["Arch", "Manual", "Low", "Other"]
    );
    let replay = plan_menu_update(&sorted, &scope, &changes, &policy)
        .unwrap()
        .apply(&sorted)
        .unwrap();
    assert_eq!(replay.to_string(), sorted.to_string());

    policy.group_order = vec!["Low".into(), "Other".into()];
    let overridden = plan_menu_update(&sorted, &scope, &changes, &policy)
        .unwrap()
        .apply(&sorted)
        .unwrap();
    assert_eq!(
        overridden
            .semantic(UEFI)
            .unwrap()
            .roots()
            .map(EntryRef::title)
            .collect::<Vec<_>>(),
        ["Low", "Manual", "Other", "Arch"]
    );
}

#[test]
fn moves_the_discovered_group_even_when_priority_sorting_cannot_move_a_macro_group() {
    let other = "0123456789abcdef0123456789abcdef";
    let low = "22222222222222222222222222222222";
    let generated = "33333333333333333333333333333333";
    let current = text(&format!(
        "${{GROUP}}=/+Generated\n\
         /+Other operating systems\n#@bootsmith group {other}\n//Windows\nprotocol: efi\npath: boot():/windows.efi\n\
         /+Low\n#@bootsmith group {low} priority=5\n//Linux\nprotocol: linux\npath: boot():/low\n\
         /+Arch\n#@bootsmith group {MACHINE}\n//Linux\nprotocol: linux\npath: boot():/arch\n\
         /Manual\nprotocol: efi\npath: boot():/manual.efi\n\
         ${{GROUP}}\n#@bootsmith group {generated} priority=100\n//Linux\nprotocol: linux\npath: boot():/generated\n"
    ));
    let scope = ValidationScope::Single(UEFI);
    let policy = MenuUpdatePolicy {
        trailing_group: Some(other.parse().unwrap()),
        order_groups_by_priority: true,
        group_order: vec!["Arch".into()],
        ..MenuUpdatePolicy::default()
    };
    let plan = plan_menu_update(&current, &scope, &ManagedChanges::new(), &policy).unwrap();
    assert_eq!(plan.summary().implicit_default_changed, [UEFI]);
    let updated = plan.apply(&current).unwrap();
    assert_eq!(
        updated
            .semantic(UEFI)
            .unwrap()
            .roots()
            .map(EntryRef::title)
            .collect::<Vec<_>>(),
        [
            "Arch",
            "Low",
            "Manual",
            "Generated",
            "Other operating systems"
        ]
    );
}

#[test]
fn ordering_with_a_generated_child_reports_its_source() {
    let src = format!(
        concat!(
            "${{CHILD}}=//Generated\n/+Arch\n#@bootsmith group {}\n",
            "//Literal\n#@bootsmith entry literal priority=1\nprotocol: linux\npath: boot():/literal\n",
            "${{CHILD}}\n#@bootsmith entry generated priority=99\nprotocol: linux\npath: boot():/generated\n",
        ),
        MACHINE
    );
    let current = text(&src);
    let changes = ManagedChanges::new().remove(group("Arch"), key("absent", BootVariant::Normal));
    let policy = MenuUpdatePolicy {
        ordering: ManagedOrder::Priority,
        ..MenuUpdatePolicy::default()
    };
    assert!(
        matches!(plan_menu_update(&current, &ValidationScope::Single(UEFI), &changes, &policy),
        Err(ManagedError::Semantic(SemanticEditError::Field(SemanticError { origin, .. })))
        if u32::from(origin.line.start()) as usize == src.rfind("${CHILD}").unwrap())
    );
    assert_eq!(current.to_string(), src);
}

#[test]
fn the_last_child_removes_only_an_empty_managed_group_after_the_batch() {
    let owner = group("Arch");
    let linux_key = key("linux", BootVariant::Normal);
    let initial = text("/Manual\nprotocol: linux\npath: boot():/manual\n");
    let scope = ValidationScope::Single(UEFI);
    let policy = MenuUpdatePolicy::default();
    let installed = plan_menu_update(
        &initial,
        &scope,
        &ManagedChanges::new().upsert(ManagedEntry::new(
            owner.clone(),
            linux_key.clone(),
            linux("linux", "boot():/kernel", &[], None),
        )),
        &policy,
    )
    .unwrap()
    .apply(&initial)
    .unwrap();
    let remove = ManagedChanges::new().remove(owner.clone(), linux_key.clone());
    let removed = plan_menu_update(&installed, &scope, &remove, &policy)
        .unwrap()
        .apply(&installed)
        .unwrap();
    assert_eq!(removed.to_string(), initial.to_string());
    assert_eq!(
        plan_menu_update(&removed, &scope, &remove, &policy)
            .unwrap()
            .apply(&removed)
            .unwrap()
            .to_string(),
        initial.to_string()
    );

    let source = installed
        .to_string()
        .replace("//linux\n", "# retained authored note\n//linux\n");
    let authored = text(&source);
    let retained = plan_menu_update(&authored, &scope, &remove, &policy)
        .unwrap()
        .apply(&authored)
        .unwrap();
    assert!(retained.to_string().contains("# retained authored note"));
    assert!(retained.to_string().contains("/+Arch"));

    let batch = remove.upsert(ManagedEntry::new(
        owner,
        key("linux-lts", BootVariant::Normal),
        linux("linux-lts", "boot():/lts", &[], None),
    ));
    let replaced = plan_menu_update(&installed, &scope, &batch, &policy)
        .unwrap()
        .apply(&installed)
        .unwrap()
        .to_string();
    assert!(replaced.contains("/+Arch\n"));
    assert!(replaced.contains("//linux-lts\n"));
}

#[test]
fn adding_a_generator_keeps_the_resolved_default() {
    let group = group("Arch");
    let base = key("linux", BootVariant::Normal);
    let mkinitcpio = base.clone().with_generator("mkinitcpio").unwrap();
    let booster = base.with_generator("booster").unwrap();
    let source = text(&format!(
        "default_entry: Arch/linux\n/+Arch\n#@bootsmith group {MACHINE}\n//linux\n#@bootsmith entry linux/mkinitcpio\nprotocol: linux\npath: boot():/original\n"
    ));
    let changes = ManagedChanges::new()
        .upsert(
            ManagedEntry::new(
                group.clone(),
                mkinitcpio.clone(),
                linux("linux (mkinitcpio)", "boot():/mkinitcpio", &[], None),
            )
            .with_generated_title(true),
        )
        .upsert(
            ManagedEntry::new(
                group.clone(),
                booster.clone(),
                linux("linux (Booster)", "boot():/booster", &[], None),
            )
            .with_generated_title(true),
        );
    let scope = ValidationScope::Single(UEFI);
    let policy = MenuUpdatePolicy {
        ordering: ManagedOrder::KernelOrder {
            first: vec![],
            standard: vec!["linux".parse().unwrap()],
        },
        generator_order: vec!["mkinitcpio".into(), "booster".into()],
        ..MenuUpdatePolicy::default()
    };
    let both = plan_menu_update(&source, &scope, &changes, &policy)
        .unwrap()
        .apply(&source)
        .unwrap();
    let view = both.semantic(UEFI).unwrap();
    assert_eq!(
        view.roots()
            .next()
            .unwrap()
            .children()
            .map(EntryRef::title)
            .collect::<Vec<_>>(),
        ["linux (mkinitcpio)", "linux (Booster)"],
    );
    assert!(
        matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. }
        if entry.title() == "linux (mkinitcpio)" && EntryMetadata::read(entry).unwrap().kernel == Some(mkinitcpio.clone()))
    );
    assert_eq!(mkinitcpio.menu_id(), "linux.mkinitcpio");
    let replay = plan_menu_update(&both, &scope, &changes, &policy)
        .unwrap()
        .apply(&both)
        .unwrap();
    assert_eq!(replay.to_string(), both.to_string());
    let switch = ManagedChanges::new()
        .remove(group.clone(), mkinitcpio)
        .upsert(
            ManagedEntry::new(group, booster, linux("linux", "boot():/booster", &[], None))
                .with_generated_title(true),
        );
    assert!(plan_menu_update(&both, &scope, &switch, &policy).is_err());
    let switch_default = MenuUpdatePolicy {
        default_entry: DefaultPolicy::Select("Arch/linux".parse().unwrap()),
        ..policy
    };
    assert!(
        plan_menu_update(&both, &scope, &switch, &switch_default)
            .unwrap()
            .apply(&both)
            .unwrap()
            .to_string()
            .contains("#@bootsmith entry linux/booster")
    );
}

#[test]
fn only_literal_unambiguous_annotations_claim_an_entry() {
    let source = text(
        "/Manual\n# bootsmith entry linux\n#@other entry linux\ncomment: kernel-id=linux machine-id=1234567890abcdef1234567890abcdef\n",
    );
    let view = source.semantic(UEFI).unwrap();
    let metadata = EntryMetadata::read(view.roots().next().unwrap()).unwrap();
    assert!(metadata.machine_id.is_none() && metadata.kernel.is_none());
    for bad in [
        "#@bootsmith entry linux/booster extra",
        "#@bootsmith entry linux/booster/dracut",
        "#@bootsmith entry linux/booster\n#@bootsmith entry linux/booster",
        "#@bootsmith entry linux/booster\n#@bootsmith group 1234567890abcdef1234567890abcdef",
        "#@bootsmith entry linux/${NAME}",
        "${MARKER}",
        "#@bootsmith group invalid",
    ] {
        let document = text(&format!(
            "${{NAME}}=booster\n${{MARKER}}=#@bootsmith entry linux\n/Test\n{bad}\nprotocol: linux\n"
        ));
        let view = document.semantic(UEFI).unwrap();
        let entry = view.roots().next().unwrap();
        assert!(
            matches!(
                EntryMetadata::read(entry),
                Err(ManagedError::Ambiguous { .. })
            ),
            "{bad}"
        );
    }
}

#[test]
fn kernel_release_changes_preserve_identity_and_personal_comments() {
    let scope = ValidationScope::Single(UEFI);
    let update = |source: &Document, description: &str| {
        let entry = ManagedEntry::new(
            group("Arch"),
            key("linux-custom", BootVariant::Normal)
                .with_generator("booster")
                .unwrap(),
            linux("linux-custom", "boot():/kernel", &[], None),
        )
        .with_description(Some(description.into()));
        plan_menu_update(
            source,
            &scope,
            &ManagedChanges::new().upsert(entry),
            &MenuUpdatePolicy::default(),
        )
        .unwrap()
        .apply(source)
        .unwrap()
    };
    let initial = update(&text(""), "Linux 6.1 · Booster");
    let next = update(&initial, "Linux 6.2 · Booster");
    assert_eq!(
        next.to_string(),
        initial.to_string().replace("Linux 6.1", "Linux 6.2")
    );
    assert_eq!(
        update(&next, "Linux 6.2 · Booster").to_string(),
        next.to_string()
    );
    let missing = text(
        &next
            .to_string()
            .replace("    comment: Linux 6.2 · Booster\n", ""),
    );
    assert_eq!(
        update(&missing, "Linux 6.2 · Booster").to_string(),
        next.to_string()
    );
    let custom = text(
        &next
            .to_string()
            .replace("Linux 6.2 · Booster", "Linux for work"),
    );
    assert_eq!(
        update(&custom, "Linux 6.3 · Booster").to_string(),
        custom.to_string()
    );
}
