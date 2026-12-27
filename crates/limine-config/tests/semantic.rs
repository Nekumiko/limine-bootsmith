use limine_config::semantic::*;
use limine_config::{Document, EntryTitle};

const UEFI: BootTarget =
    BootTarget::new(Firmware::Uefi, Architecture::X86_64, Architecture::X86_64);
const BIOS: BootTarget = BootTarget::new(Firmware::Bios, Architecture::X86_64, Architecture::Ia32);

fn document(text: &str) -> Document {
    Document::parse(text).unwrap()
}
fn digest(byte: u8) -> Blake2bDigest {
    Blake2bDigest::from_bytes([byte; 64])
}

#[test]
fn expands_then_resolves_globals_aliases_and_visibility() {
    let source = document(concat!(
        "${HEADER}=/+System\n${KEY}=PaTh\n",
        "WaLLpaPer: boot():/a\nwallpaper: boot():/b\n\n",
        "${HEADER}\n",
        "//Linux\n PrOtOcOl: linux\n KERNEL_PATH: boot():/shadowed\n",
        " ${KEY}: $boot():/vmlinuz-${ARCH}\n path: boot():/duplicate\n",
        " cmdline: secondary\n KeRnEl_CmDlInE: effective\n",
        " module_path: boot():/early\nmodule_path: boot():/initramfs\n",
        "//Missing\n protocol: linux\n",
        "//Broken\n protocol: linux\n path: invalid\n",
        "//Unsupported\n protocol: Unix\n path: boot():/opaque\n",
        "//Other firmware\n protocol: uefi\nimage_path: boot():/uki\n",
        " default_entry: 6\n"
    ));
    let view = source.semantic(BIOS).unwrap();
    let entries: Vec<_> = view.entries().collect();
    assert_eq!(entries[0].kind(), EntryKind::Directory);
    assert_eq!(entries[0].title(), "System");
    assert_eq!(entries[0].origin().macros.len(), 1);
    assert!(entries[0].origin().macros[0].definition.is_some());
    let mut files = view.global_files();
    assert_eq!(
        files.next().unwrap().checksum_target().unwrap().path(),
        "/a"
    );
    assert_eq!(
        files.next().unwrap().checksum_target().unwrap().path(),
        "/b"
    );
    let linux = entries[1];
    let kernel = linux.kernel().unwrap().unwrap().value;
    assert_eq!(kernel.uri().path(), "/vmlinuz-x86-64");
    assert_eq!(kernel.uri().compression(), Compression::Gzip);
    assert_eq!(kernel.occurrence().option().key(), "PaTh");
    assert_eq!(linux.command_line().unwrap().unwrap().value, "effective");
    assert_eq!(
        linux
            .initrds()
            .map(|file| file.unwrap().uri().path().to_owned())
            .collect::<Vec<_>>(),
        ["/early", "/initramfs"]
    );
    assert_eq!(
        linux
            .options()
            .filter(|option| option.status() == OptionStatus::Shadowed)
            .count(),
        3
    );
    assert!(entries[2].kernel().unwrap().is_none());
    assert!(entries[3].kernel().is_err());
    assert_eq!(entries[4].kind(), EntryKind::Unsupported("Unix"));
    assert!(!entries[5].visible().unwrap());
    assert!(matches!(view.default_entry(), DefaultEntry::Absent));
}

#[test]
fn applies_the_exact_byte_cutoff_after_expansion() {
    let input = format!(
        "${{LAST}}=é\n/A\nprotocol: linux\npath: boot():/{}é\n/B\nprotocol: linux\npath: boot():/{}é\n/C\nprotocol: linux\npath: boot():/{}${{LAST}}\n",
        "a".repeat(4094 - "boot():/".len()),
        "b".repeat(4095 - "boot():/".len()),
        "c".repeat(4094 - "boot():/".len())
    );
    let source = document(&input);
    let view = source.semantic(UEFI).unwrap();
    let mut entries = view.entries();
    for (name, split) in [("A", true), ("B", false), ("C", true)] {
        let entry = entries.next().unwrap();
        assert_eq!(entry.title(), name);
        let file = entry.file_occurrences().next().unwrap();
        if split {
            let error = file.strict().unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::SplitUtf8);
            assert_eq!(usize::from(error.origin.expanded.len()), MAX_OPTION_BYTES);
            let end = usize::from(error.origin.expanded.end());
            assert!(!view.expanded_text().is_char_boundary(end));
            if name == "C" {
                assert!(error.origin.macros[0].definition.is_some());
            }
        } else {
            assert_eq!(
                file.strict().unwrap().uri().path().len(),
                MAX_OPTION_BYTES - "boot():".len()
            );
        }
    }
    assert!(
        format!("boot():/{}", "a".repeat(MAX_OPTION_BYTES))
            .parse::<FileUri>()
            .is_err()
    );
}

#[test]
fn parses_boot_disk_and_pxe_syntax_and_limine_final_hash() {
    let uri: FileUri = "$boot(192.0.2.1):/with#in-path#"
        .to_owned()
        .add_digest(digest(0xAB))
        .parse()
        .unwrap();
    let Resource::Boot(argument) = uri.resource() else {
        panic!("expected boot resource")
    };
    assert!(argument.disk_partition().is_err());
    assert_eq!(
        argument.pxe_server().unwrap().unwrap().octets(),
        [192, 0, 2, 1]
    );
    assert_eq!(uri.path().as_str(), "/with#in-path");
    assert_eq!(uri.digest(), Some(digest(0xAB)));
    assert!(uri.clone().with_digest(None).is_err());
    assert_eq!(uri.to_string().parse::<FileUri>().unwrap(), uri);
    let empty: FileUri = "boot():/vmlinuz".parse().unwrap();
    let Resource::Boot(arg) = empty.resource() else {
        panic!("expected boot resource")
    };
    assert!(arg.disk_partition().unwrap().is_none());
    assert_eq!(empty.as_ref().to_owned().unwrap(), empty);
    assert!("boot():/vmlinuz#".parse::<FileUri>().is_err());
    assert!("boot():/".parse::<FileUri>().is_err());
}

trait AppendDigest {
    fn add_digest(self, digest: Blake2bDigest) -> String;
}
impl AppendDigest for String {
    fn add_digest(self, digest: Blake2bDigest) -> String {
        self + &digest.to_string().to_uppercase()
    }
}

#[test]
fn digest_edits_preserve_crlf_macros_spacing_and_recovery() {
    let source = concat!(
        "${K}=Path\r\n/Broken grammar\r\n    malformed line\r\n",
        "/Linux\r\n    PROTOCOL: linux\r\n",
        "    KeRNeL_Path:\tboot():/shadowed\r\n",
        "    ${K}:  boot():/vmlinuz-${ARCH}#wrong \t\r\n\r\n"
    );
    let current = document(source);
    let view = current.semantic(UEFI).unwrap();
    let entry = view.entries().last().unwrap();
    assert!(entry.kernel().is_err());
    let occurrence = entry.file_occurrences().next().unwrap();
    assert_eq!(
        occurrence.checksum_target().unwrap().path(),
        "/vmlinuz-x86-64"
    );
    assert!(matches!(
        occurrence.authored_digest().unwrap(),
        AuthoredDigest::Malformed {
            suffix: "#wrong",
            ..
        }
    ));
    let scope = ValidationScope::Single(UEFI);
    let changed = edit_digest(&current, &scope, occurrence, Some(digest(42))).unwrap();
    assert_eq!(
        changed.to_string(),
        source.replace("#wrong", &format!("#{}", digest(42)))
    );
    assert!(matches!(
        edit_digest(&changed, &scope, occurrence, None),
        Err(SemanticEditError::StaleRevision)
    ));
    let updated = changed.semantic(UEFI).unwrap();
    let cleared = edit_digest(&changed, &scope, updated.files().next().unwrap(), None).unwrap();
    assert_eq!(cleared.to_string(), source.replace("#wrong", ""));
}

fn linux(title: &str) -> EntrySpec {
    EntrySpec::new(
        EntryTitle::new(title).unwrap(),
        LinuxSpec::new("boot():/vmlinuz".parse().unwrap()),
    )
    .unwrap()
}

fn efi(title: &str) -> EntrySpec {
    EntrySpec::new(
        EntryTitle::new(title).unwrap(),
        EfiChainloadSpec::new("boot():/uki.efi".parse().unwrap()),
    )
    .unwrap()
}

#[test]
fn preserves_unresolved_defaults_and_rewrites_shared_rows() {
    let scope = ValidationScope::shared([BIOS, UEFI]).unwrap();
    let current = document("default_entry: 2\n/Old\n protocol: linux\n path: boot():/vmlinuz\n");
    let insert = EntryEdit::Insert {
        position: EntryPlacement::LastRoot,
        spec: linux("Second"),
    };
    assert!(matches!(
        edit_entry(&current, &scope, insert.clone(), &DefaultPolicy::Preserve),
        Err(SemanticEditError::Conflict { .. })
    ));
    assert!(edit_entry(&current, &scope, insert, &DefaultPolicy::AllowChange).is_ok());

    for title in ["Old", "${FW_TYPE}"] {
        let current = document(&format!(
            "default_entry: 1\n/{title}\n protocol: linux\n path: boot():/vmlinuz\n"
        ));
        let view = current.semantic(UEFI).unwrap();
        let insert = EntryEdit::Insert {
            position: EntryPlacement::Before(view.entries().next().unwrap()),
            spec: efi("UEFI shell"),
        };
        let outcome = edit_entry(&current, &scope, insert, &DefaultPolicy::Preserve);
        if title == "Old" {
            let updated = outcome.unwrap().document;
            assert!(updated.to_string().starts_with("default_entry: Old\n"));
            for &target in scope.targets() {
                let view = updated.semantic(target).unwrap();
                assert!(
                    matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == "Old")
                );
            }
        } else {
            assert!(
                matches!(outcome, Err(SemanticEditError::Conflict { .. })),
                "{outcome:?}"
            );
        }
    }
}

#[test]
fn duplicate_path_escaping_and_collapsed_directories() {
    let current = document(concat!(
        r"default_entry: Group\/sub/Dup\#tag#1",
        "\n",
        "/Group/sub\n//Dup#tag\nprotocol: efi\n//Dup#tag\nprotocol: linux\n",
        "//Dup#tag\nprotocol: linux\n//Dup#tag\nprotocol: linux\n"
    ));
    let bios = current.semantic(BIOS).unwrap();
    assert_eq!(bios.visible_rows().count(), 1);
    let DefaultEntry::Resolved { entry, .. } = bios.default_entry() else {
        panic!("expected duplicate under collapsed group")
    };
    assert_eq!(
        bios.path_for(entry).unwrap().to_string(),
        r"Group\/sub/Dup\#tag#1"
    );
    assert_eq!(entry.title(), "Dup#tag");
    let updated = edit_entry(
        &current,
        &ValidationScope::Single(BIOS),
        EntryEdit::Rename {
            entry,
            title: EntryTitle::new(r"New\title#0").unwrap(),
        },
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    assert!(
        updated
            .to_string()
            .starts_with(r"default_entry: Group\/sub/New\\title\#0")
    );
    let view = updated.semantic(BIOS).unwrap();
    assert!(
        matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == r"New\title#0")
    );
}

#[test]
fn module_move_and_remove_keep_limine_tuple_alias_precedence() {
    let source = concat!(
        "/Native\nprotocol: limine\npath: boot():/kernel\n",
        "  module_path: boot():/one\n  module_cmdline: shadow\n  module_string: first\n",
        "  other-option: keep me\n",
        "  module_path: boot():/two\n  module_cmdline: second\n",
        "  module_path: boot():/three\n"
    );
    let current = document(source);
    let view = current.semantic(UEFI).unwrap();
    let entry = view.entries().next().unwrap();
    let modules: Vec<_> = entry.modules().collect();
    assert_eq!(modules[0].argument().unwrap().unwrap().value, "first");
    let scope = ValidationScope::Single(UEFI);
    let updated = edit_modules(
        &current,
        &scope,
        ModuleEdit::MoveBefore {
            module: modules[1],
            before: modules[0],
        },
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    let view = updated.semantic(UEFI).unwrap();
    let modules: Vec<_> = view.entries().next().unwrap().modules().collect();
    assert_eq!(modules[0].argument().unwrap().unwrap().value, "second");
    assert_eq!(modules[1].argument().unwrap().unwrap().value, "first");
    let updated = edit_modules(
        &updated,
        &scope,
        ModuleEdit::Remove(modules[1]),
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    assert!(updated.to_string().contains("other-option: keep me"));
    assert!(!updated.to_string().contains("shadow"));
    let view = updated.semantic(UEFI).unwrap();
    let args: Vec<_> = view
        .entries()
        .next()
        .unwrap()
        .modules()
        .map(|module| module.argument().unwrap().map(|arg| arg.value))
        .collect();
    assert_eq!(args, [Some("second"), None]);
}

#[test]
fn timeout_and_command_line_preserve_existing_spelling() {
    let document =
        document("TiMeOuT:\t1.20\n/Kernel\nPrOtOcOl: linux\nPaTh:\tboot():/one\nCmDlInE: keep\n");
    let scope = ValidationScope::Single(UEFI);
    let same = set_timeout(&document, &scope, FieldPatch::Set("1.2".parse().unwrap())).unwrap();
    assert_eq!(same.to_string(), document.to_string());
    let view = document.semantic(UEFI).unwrap();
    let updated = edit_entry(
        &document,
        &scope,
        EntryEdit::Update {
            entry: view.entries().next().unwrap(),
            patch: EntryPatch {
                boot: BootPatch::ReplaceFile("boot():/two".parse().unwrap()),
                ..EntryPatch::default()
            },
        },
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    assert!(
        updated
            .to_string()
            .contains("PaTh:\tboot():/two\nCmDlInE: keep")
    );
}

#[test]
fn configured_directory_is_a_row_but_never_a_boot_entry() {
    for selector in ["Group", "1"] {
        let doc = document(&format!(
            "default_entry: {selector}\n/+Group\n//Linux\nprotocol: linux\npath: boot():/kernel\n"
        ));
        let view = doc.semantic(UEFI).unwrap();
        assert!(
            matches!(view.default_row(), DefaultEntry::Resolved { entry, .. } if entry.is_directory())
        );
        assert!(matches!(
            view.default_entry(),
            DefaultEntry::Unresolved { .. }
        ));
    }
}
