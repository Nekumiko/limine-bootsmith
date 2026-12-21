use limine_config::{
    AstNode, DiagnosticKind, Document, EditError, Editor, Entry, EntryBoundaryOrigin,
    EntryPosition, EntryTitle, ExpansionError, Item, Line, LineEnding, LinePosition, MacroContext,
    MacroName, OptionName, TemplatePart, TextRange, TextSize,
};
use proptest::prelude::*;

fn parse(source: &str) -> Document {
    Document::parse(source).unwrap()
}

fn title(entry: &Entry) -> String {
    entry.header().title().text().to_string()
}

fn entry_titles(document: &Document) -> Vec<String> {
    document
        .config()
        .entries()
        .map(|entry| title(&entry))
        .collect()
}

fn rejected_edit(
    document: &Document,
    error: EditError,
    command: impl FnOnce(&mut Editor) -> Result<(), EditError>,
) -> Document {
    let result = document
        .edit(|edit| {
            let source = edit.source().to_owned();
            let diagnostics = edit.diagnostics().to_vec();
            let root = edit.config().clone();
            let handles: Vec<_> = root.syntax().descendants().collect();
            assert_eq!(command(edit), Err(error));
            assert_eq!(edit.source(), source);
            assert_eq!(edit.diagnostics(), diagnostics);
            assert_eq!(edit.config(), &root);
            assert!(edit.config().syntax().descendants().eq(handles));
            Ok(())
        })
        .unwrap();
    assert_eq!(result.to_string(), document.to_string());
    result
}

fn boundary_error(source: &str, line: &str, origin: EntryBoundaryOrigin) -> EditError {
    EditError::AmbiguousEntryBoundary {
        range: TextRange::at(
            TextSize::try_from(source.find(line).unwrap()).unwrap(),
            TextSize::try_from(line.len()).unwrap(),
        ),
        origin,
    }
}

#[test]
fn round_trips_and_exposes_modern_syntax() {
    let source = concat!(
        "# config λ\r\n",
        "TIMEOUT:\t1  \r\n",
        "${KEY}=path\r\n",
        "/+ Machines \r\n",
        "\tcomment: a directory\n",
        "  //Arch Linux\r\n",
        "protocol: linux\r\n",
        "\t${KEY}: boot():/EFI/arch.efi#tag\n",
        "Module_Path: one\n",
        "module_path: two\r\n",
        "cmdline: \"spaces\" # keep ${ARCH}\n",
        "timeout: 3\n",
        "/Next",
    );
    let document = parse(source);
    assert_eq!(document.to_string(), source);
    assert!(document.diagnostics().is_empty());
    assert_eq!(
        document
            .config()
            .options_named("timeout")
            .next()
            .unwrap()
            .value()
            .text()
            .to_string(),
        "1"
    );
    assert_eq!(entry_titles(&document), ["Machines", "Next"]);
    let directory = document.config().entries().next().unwrap();
    assert!(directory.is_directory());
    assert!(directory.header().is_expanded());
    let arch = directory.entries().next().unwrap();
    assert_eq!(arch.parent(), Some(directory));
    assert_eq!(arch.header().slash_count(), 2);
    assert_eq!(arch.options_named("MODULE_PATH").count(), 2);
    assert_eq!(arch.options_named("timeout").count(), 1);
    let dynamic = arch.options().nth(1).unwrap();
    assert!(
        matches!(dynamic.key().parts().next(), Some(TemplatePart::Reference(reference)) if reference.name() == "KEY")
    );
    assert_eq!(
        dynamic.value().text().to_string(),
        "boot():/EFI/arch.efi#tag"
    );
}

#[test]
fn recovers_at_headers_and_physical_lines() {
    let source = "//Orphan\r\nprotocol: linux\n/A\n///Skipped\ncmdline: ${OPEN\n nonsense\n//Good\n\0\n/Final\r";
    let document = parse(source);
    assert_eq!(document.to_string(), source);
    assert_eq!(entry_titles(&document), ["Orphan", "A", "Final\r"]);
    assert_eq!(document.config().options().count(), 0);
    let mut entries = document.config().entries();
    assert!(!entries.next().unwrap().has_valid_depth());
    let a = entries.next().unwrap();
    let children: Vec<_> = a.entries().collect();
    assert!(!children[0].has_valid_depth());
    assert!(children[1].has_valid_depth());
    assert_eq!(children[0].options_named("cmdline").count(), 1);
    let diagnostics = document.diagnostics();
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.kind == DiagnosticKind::OrphanEntry)
            .count(),
        2
    );
    let unclosed = diagnostics
        .iter()
        .find(|d| d.kind == DiagnosticKind::UnclosedMacro)
        .unwrap();
    assert_eq!(
        &source[usize::from(unclosed.range.start())..usize::from(unclosed.range.end())],
        "${OPEN"
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::BareCarriageReturn)
    );
    assert!(diagnostics.iter().any(|d| d.kind == DiagnosticKind::Nul));
}

#[test]
fn recognizes_macro_definitions_and_deferred_lines_without_expanding_source() {
    let source = concat!(
        "${ARCH}=overridden\r\n",
        "${KEY}=timeout\r\n",
        "${HEADER}=/+Directory\n",
        "${KEY}: 0\n",
        "${HEADER}\n",
        "//Child\n",
        "${LATER}=first\n",
        "cmdline: ${ARCH}:${FW_TYPE}:${LOADER_ARCH}:${LATER}:${MISSING}:${UNEXPANDED}\n",
        "${LATER}=last\n",
        "${UNEXPANDED}=${ARCH}\n",
    );
    let document = parse(source);
    assert!(
        document
            .config()
            .items()
            .any(|item| matches!(item, Item::Line(Line::Recovery(line)) if line.is_deferred()))
    );
    assert_eq!(document.config().macro_definitions().count(), 6);
    let context = MacroContext::new("x86-64", "UEFI", "ia-32");
    let expanded = document.expand(&context).unwrap();
    assert_eq!(
        expanded.to_string(),
        "timeout: 0\n/+Directory\n//Child\ncmdline: overridden:UEFI:ia-32:last::${ARCH}\n"
    );
    assert!(expanded.diagnostics().is_empty());
    assert_eq!(expanded.config().macro_references().count(), 0);
    let directory = expanded.config().entries().next().unwrap();
    assert_eq!(title(&directory), "Directory");
    assert_eq!(title(&directory.entries().next().unwrap()), "Child");
    assert_eq!(document.to_string(), source);
}

#[test]
fn reports_macro_limits_and_bounds_expansion() {
    let context = MacroContext::new("x86-64", "UEFI", "ia-32");
    let document = parse("  cmdline: \r${BROKEN");
    let Err(ExpansionError::InvalidSource(error)) = document.expand(&context) else {
        panic!("expected an unclosed reference");
    };
    assert_eq!(error.kind, DiagnosticKind::UnclosedMacro);
    assert_eq!(usize::from(error.range.start()), 12);
    let document = parse("${X}=long\ncmdline: ${X}${X}\n");
    assert_eq!(
        document
            .expand(&context.with_max_output_bytes(12))
            .unwrap_err(),
        ExpansionError::OutputLimit { limit: 12 },
    );
    let document = parse(&format!("${{{}}}=a\n", "n".repeat(1024)));
    assert!(
        document
            .diagnostics()
            .iter()
            .any(|d| d.kind == DiagnosticKind::MacroNameTooLong)
    );
    assert!(
        matches!(document.expand(&context), Err(ExpansionError::InvalidSource(diagnostic)) if diagnostic.kind == DiagnosticKind::MacroNameTooLong)
    );
    let document = parse(&format!("${{M}}={}\n", "m".repeat(2048)));
    assert!(
        document
            .diagnostics()
            .iter()
            .any(|d| d.kind == DiagnosticKind::MacroValueTooLong)
    );
}

#[test]
fn expansion_streams_short_lines_and_normalizes_definitions() {
    let context = MacroContext::new("x86-64", "UEFI", "ia-32");
    let document = parse(&"#\n".repeat(100_000));
    assert_eq!(
        document
            .expand(&context.with_max_output_bytes(8))
            .unwrap_err(),
        ExpansionError::OutputLimit { limit: 8 },
    );

    let source = "\t${KEY}=first\n  ${K\rEY}=pa\rth \r\n${KEY}: ${ARCH}\r\n";
    let document = parse(source);
    assert_eq!(
        document.expand(&context).unwrap().to_string(),
        "path: x86-64\n"
    );
    assert_eq!(document.to_string(), source);
}

#[test]
fn edits_fields_and_preserves_surrounding_bytes() {
    let start = "# keep\r\nDEFAULT_ENTRY: A\r\n/A\r\n\tProtocol:\tlinux \n\tmodule_path: one\r\n\tmodule_path: two";
    let original = parse(start);
    let edited = original
        .edit(|edit| {
            let entry = edit.config().entries().next().unwrap();
            edit.rename_entry(&entry, EntryTitle::new("+B").unwrap())?;
            let entry = edit.config().entries().next().unwrap();
            edit.set_expanded(&entry, true)?;
            let entry = edit.config().entries().next().unwrap();
            edit.set_expanded(&entry, false)?;
            let entry = edit.config().entries().next().unwrap();
            let option = entry.options_named("protocol").next().unwrap();
            edit.set_option_value(&option, "efi")?;
            let entry = edit.config().entries().next().unwrap();
            let second = entry.options_named("module_path").nth(1).unwrap();
            edit.rename_option(&second, OptionName::new("kernel_path").unwrap())?;
            let entry = edit.config().entries().next().unwrap();
            edit.insert_option(
                LinePosition::LastIn(entry.into()),
                OptionName::new("cmdline").unwrap(),
                "${ARCH} # retained",
            )
        })
        .unwrap();
    assert_eq!(
        edited.to_string(),
        "# keep\r\nDEFAULT_ENTRY: A\r\n/ +B\r\n\tProtocol:\tefi \n\tmodule_path: one\r\n\tkernel_path: two\r\n\tcmdline: ${ARCH} # retained"
    );
    assert_eq!(original.to_string(), start);
}

#[test]
fn moves_and_copies_subtrees_with_boundary_trivia() {
    let source = "# heading\n/A\noption: a\n\n# before child\n//Child\n    # body\n    cmdline: child\n# before B\n/B\nprotocol: linux\n# footer";
    let original = parse(source);
    let moved = original
        .edit(|edit| {
            let mut entries = edit.config().entries();
            let a = entries.next().unwrap();
            let b = entries.next().unwrap();
            edit.move_entry(&a, EntryPosition::LastChild(b.into()))
        })
        .unwrap();
    assert_eq!(
        moved.to_string(),
        "# heading\n# before B\n/B\nprotocol: linux\n//A\noption: a\n\n# before child\n///Child\n    # body\n    cmdline: child\n# footer",
    );
    let copied = moved
        .edit(|edit| {
            let b = edit.config().entries().next().unwrap();
            let a = b.entries().next().unwrap();
            edit.copy_entry(&a, EntryPosition::Before(b))
        })
        .unwrap();
    assert_eq!(entry_titles(&copied), ["A", "B"]);
    assert!(copied.diagnostics().is_empty());
    assert_eq!(copied.to_string().matches("# before child").count(), 2);
    assert_eq!(copied.to_string().matches("# before B").count(), 1);
    let removed = copied
        .edit(|edit| {
            let a = edit.config().entries().next().unwrap();
            edit.remove_entry(&a)
        })
        .unwrap();
    assert_eq!(removed.to_string(), moved.to_string());
}

#[test]
fn inserts_replaces_reorders_and_repairs_subtrees() {
    let document = parse("/First\r\n//Broken\r\n////Bad\r\n/Last");
    let result = document
        .edit(|edit| {
            let first = edit.config().entries().next().unwrap();
            let broken = first.entries().next().unwrap();
            let bad = broken.entries().next().unwrap();
            edit.replace_line(&bad.header().into(), "///Fixed")?;
            let first = edit.config().entries().next().unwrap();
            let broken = first.entries().next().unwrap();
            edit.replace_subtree(&broken, "/Replacement\noption: set\n//Nested\n")?;
            let first = edit.config().entries().next().unwrap();
            edit.insert_subtree(EntryPosition::FirstChild(first.into()), "/Inserted\n")?;
            let first = edit.config().entries().next().unwrap();
            let last = edit.config().entries().nth(1).unwrap();
            edit.move_entry(&last, EntryPosition::Before(first))?;
            let last = edit.config().entries().next().unwrap();
            edit.insert_entry(
                EntryPosition::After(last),
                EntryTitle::new("/Quoted").unwrap(),
                false,
            )
        })
        .unwrap();
    assert!(result.diagnostics().is_empty());
    assert_eq!(entry_titles(&result), ["Last", "/Quoted", "First"]);
    let first = result.config().entries().nth(2).unwrap();
    assert_eq!(
        first
            .entries()
            .map(|entry| title(&entry))
            .collect::<Vec<_>>(),
        ["Inserted", "Replacement"]
    );
    assert_eq!(
        first
            .entries()
            .nth(1)
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .header()
            .slash_count(),
        3
    );
}

#[test]
fn rejects_structural_edits_when_expansion_adds_a_sibling() {
    let source = "${H}=/B\n/A\n${H}\nprotocol: linux\n/C\n";
    let document = parse(source);
    let a = document.config().entries().next().unwrap();
    let c = document.config().entries().nth(1).unwrap();
    assert_eq!(entry_titles(&document), ["A", "C"]);
    assert!(a.entries().next().is_none());
    let error = boundary_error(source, "${H}\n", EntryBoundaryOrigin::Document);
    rejected_edit(&document, error.clone(), |edit| edit.remove_entry(&a));
    rejected_edit(&document, error.clone(), |edit| {
        edit.replace_subtree(&a, "/New\n")
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.move_entry(&a, EntryPosition::After(c.clone()))
    });
    let unchanged = rejected_edit(&document, error, |edit| {
        edit.copy_entry(&a, EntryPosition::After(c))
    });

    let expanded = unchanged.expand(&MacroContext::new("", "", "")).unwrap();
    let entries: Vec<_> = expanded.config().entries().collect();
    assert_eq!(
        entries.iter().map(title).collect::<Vec<_>>(),
        ["A", "B", "C"]
    );
    assert!(entries.iter().all(|entry| entry.parent().is_none()));
    assert_eq!(entries[1].options_named("protocol").count(), 1);
}

#[test]
fn checks_the_destination_top_level_entry_for_generated_headers() {
    let source = "${H}=/Hidden\n/Source\n/Target\n//Child\n\t${H}: value\r\n/Other\n";
    let document = parse(source);
    let mut entries = document.config().entries();
    let movable = entries.next().unwrap();
    let target = entries.next().unwrap();
    let child = target.entries().next().unwrap();
    let other = entries.next().unwrap();
    assert_eq!(child.options().count(), 1);
    let error = boundary_error(source, "\t${H}: value\r\n", EntryBoundaryOrigin::Document);
    rejected_edit(&document, error.clone(), |edit| {
        edit.insert_entry(
            EntryPosition::FirstChild(target.clone().into()),
            EntryTitle::new("New").unwrap(),
            false,
        )
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.insert_subtree(EntryPosition::Before(child.clone()), "/New\n")
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.copy_entry(&movable, EntryPosition::After(target.clone()))
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.move_entry(&movable, EntryPosition::LastChild(child.into()))
    });
    rejected_edit(&document, error, |edit| edit.remove_entry(&target));

    let edited = document.edit(|edit| edit.remove_entry(&other)).unwrap();
    assert_eq!(entry_titles(&edited), ["Source", "Target"]);
}

#[test]
fn checks_preamble_boundaries_at_root_insertion() {
    for (source, last_child) in [
        ("${H}=/Hidden\n${H}\n/A\n", false),
        ("${H}=/Hidden\n${H}\n", false),
        ("${H}=/Hidden\n${H}\n", true),
    ] {
        let document = parse(source);
        let parent = document.config().clone().into();
        let position = if last_child {
            EntryPosition::LastChild(parent)
        } else {
            EntryPosition::FirstChild(parent)
        };
        rejected_edit(
            &document,
            boundary_error(source, "${H}\n", EntryBoundaryOrigin::Document),
            |edit| edit.insert_subtree(position, "/New\n"),
        );
    }
}

#[test]
fn detects_macro_generated_slashes_in_documents_and_fragments() {
    let source = "${SLASH}=/\n/Parent\n/${SLASH}Title\n";
    let document = parse(source);
    let entry = document.config().entries().nth(1).unwrap();
    rejected_edit(
        &document,
        boundary_error(source, "/${SLASH}Title\n", EntryBoundaryOrigin::Document),
        |edit| edit.remove_entry(&entry),
    );

    let document = parse("${SLASH}=/\n/Parent\n");
    let parent = document.config().entries().next().unwrap();
    let fragment = "/New\r\n//${SLASH}Child\r\n";
    let error = boundary_error(
        fragment,
        "//${SLASH}Child\r\n",
        EntryBoundaryOrigin::Fragment,
    );
    rejected_edit(&document, error.clone(), |edit| {
        edit.insert_subtree(EntryPosition::LastChild(parent.clone().into()), fragment)
    });
    rejected_edit(&document, error, |edit| {
        edit.replace_subtree(&parent, fragment)
    });
    rejected_edit(
        &document,
        boundary_error(
            "//${SLASH}Title",
            "//${SLASH}Title",
            EntryBoundaryOrigin::Fragment,
        ),
        |edit| {
            edit.insert_entry(
                EntryPosition::LastChild(parent.into()),
                EntryTitle::new("${SLASH}Title").unwrap(),
                false,
            )
        },
    );
}

#[test]
fn checks_fragment_definitions_at_the_insertion_position() {
    let document = parse("/A\n${PREFIX}=/\n");
    let a = document.config().entries().next().unwrap();
    let fragment = "/${PREFIX}New\n${PREFIX}=flat\n";
    rejected_edit(
        &document,
        boundary_error(fragment, "/${PREFIX}New\n", EntryBoundaryOrigin::Fragment),
        |edit| edit.insert_subtree(EntryPosition::Before(a.clone()), fragment),
    );
    let edited = document
        .edit(|edit| edit.insert_subtree(EntryPosition::After(a), fragment))
        .unwrap();
    let expanded = edited.expand(&MacroContext::new("", "", "")).unwrap();
    assert_eq!(expanded.to_string(), "/A\n/flatNew\n");
}

#[test]
fn protects_boundary_definitions_used_in_other_entries() {
    let source = concat!(
        "/Definitions\n${H}=/Hidden\n",
        "/Override\n${H}=literal\n",
        "/Consumer\n${H}: value\n",
        "/Last\n",
    );
    let document = parse(source);
    let mut entries = document.config().entries();
    let definitions = entries.next().unwrap();
    let overriding = entries.next().unwrap();
    let last = entries.nth(1).unwrap();
    let error = boundary_error(source, "${H}: value\n", EntryBoundaryOrigin::Document);
    rejected_edit(&document, error.clone(), |edit| {
        edit.remove_entry(&overriding)
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.replace_subtree(&overriding, "/Replacement\n")
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.move_entry(&definitions, EntryPosition::After(last.clone()))
    });
    rejected_edit(&document, error.clone(), |edit| {
        edit.copy_entry(&definitions, EntryPosition::After(last.clone()))
    });
    rejected_edit(&document, error, |edit| {
        edit.insert_subtree(EntryPosition::After(last), "/New\n${H}=/Hidden\n")
    });
}

#[test]
fn checks_carried_definitions_after_copying_or_moving_a_subtree() {
    let source = "/Source\n${H}=/\n//${H}Child\n/Override\n${H}=plain\n/Last\n";
    let document = parse(source);
    let entry = document.config().entries().next().unwrap();
    let last = document.config().entries().last().unwrap();
    let error = boundary_error(source, "//${H}Child\n", EntryBoundaryOrigin::Document);
    rejected_edit(&document, error.clone(), |edit| {
        edit.copy_entry(&entry, EntryPosition::After(last.clone()))
    });
    rejected_edit(&document, error, |edit| {
        edit.move_entry(&entry, EntryPosition::After(last))
    });
}

#[test]
fn allows_removing_definitions_used_after_a_fixed_boundary_prefix() {
    let source = "/Definition\n${H}=/\n/Title${H}\nprotocol: ${H}\n";
    let document = parse(source);
    let entry = document.config().entries().next().unwrap();
    let edited = document.edit(|edit| edit.remove_entry(&entry)).unwrap();
    assert_eq!(edited.to_string(), "/Title${H}\nprotocol: ${H}\n");
    let expanded = edited.expand(&MacroContext::new("", "", "")).unwrap();
    assert_eq!(expanded.to_string(), "/Title\nprotocol: \n");
}

#[test]
fn permits_proven_depths_and_respects_builtin_overrides() {
    let source = concat!(
        "${KEY}=/Earlier\n${K\rEY}=pa\rth\n${ARCH}=plain\n",
        "/ ${FW_TYPE}\n${KEY}${FW_TYPE}: value\n",
        "//${ARCH}${LOADER_ARCH}\nprotocol: ${LOADER_ARCH}\n",
        "/Last\n",
    );
    let document = parse(source);
    let first = document.config().entries().next().unwrap();
    let last = document.config().entries().nth(1).unwrap();
    let edited = document
        .edit(|edit| edit.move_entry(&first, EntryPosition::LastChild(last.into())))
        .unwrap();
    let expanded = edited
        .expand(&MacroContext::new("/", "/title", "/suffix"))
        .unwrap();
    assert_eq!(
        expanded.to_string(),
        "/Last\n// /title\npath/title: value\n///plain/suffix\nprotocol: /suffix\n",
    );

    let document = parse("/${ARCH}\n");
    let entry = document.config().entries().next().unwrap();
    rejected_edit(
        &document,
        boundary_error("/${ARCH}\n", "/${ARCH}\n", EntryBoundaryOrigin::Document),
        |edit| edit.remove_entry(&entry),
    );

    let document = parse("/${UNDEFINED}Title\n");
    let entry = document.config().entries().next().unwrap();
    assert_eq!(
        document
            .edit(|edit| edit.remove_entry(&entry))
            .unwrap()
            .to_string(),
        "",
    );
}

#[test]
fn rejects_placement_that_would_adopt_a_recovered_header() {
    let source = "/A\n///Orphan\n/B\n";
    let document = parse(source);
    let a = document.config().entries().next().unwrap();
    let b = document.config().entries().nth(1).unwrap();
    let orphan = a.entries().next().unwrap();
    assert!(!orphan.has_valid_depth());
    assert_eq!(orphan.parent(), Some(a.clone()));
    for position in [
        EntryPosition::Before(orphan),
        EntryPosition::FirstChild(a.into()),
    ] {
        rejected_edit(&document, EditError::InvalidPlacement, |edit| {
            edit.insert_entry(position.clone(), EntryTitle::new("New").unwrap(), false)
        });
        rejected_edit(&document, EditError::InvalidPlacement, |edit| {
            edit.insert_subtree(position.clone(), "/New\n")
        });
        rejected_edit(&document, EditError::InvalidPlacement, |edit| {
            edit.copy_entry(&b, position.clone())
        });
        rejected_edit(&document, EditError::InvalidPlacement, |edit| {
            edit.move_entry(&b, position)
        });
    }
    let edited = document
        .edit(|edit| edit.insert_subtree(EntryPosition::Before(b), "/New\n"))
        .unwrap();
    assert_eq!(entry_titles(&edited), ["A", "New", "B"]);
    assert_eq!(edited.diagnostics(), document.diagnostics());
}

#[test]
fn edits_macros_trivia_and_recovery_lines() {
    let document = parse("${OLD}=start\n/A\ncmdline: ${OLD}\nwrong");
    let result = document
        .edit(|edit| {
            let definition = edit.config().macro_definitions().next().unwrap();
            edit.rename_macro_definition(&definition, MacroName::new("NEW").unwrap())?;
            let definition = edit.config().macro_definitions().next().unwrap();
            edit.set_macro_value(&definition, "changed")?;
            let reference = edit.config().macro_references().next().unwrap();
            edit.rename_macro_reference(&reference, MacroName::new("NEW").unwrap())?;
            let entry = edit.config().entries().next().unwrap();
            let wrong = entry
                .items()
                .find_map(|item| match item {
                    Item::Line(Line::Recovery(line)) => Some(Line::from(line)),
                    _ => None,
                })
                .unwrap();
            edit.replace_line(&wrong, "# repaired")?;
            let reference = edit.config().macro_references().next().unwrap();
            edit.replace_macro_reference(&reference, "literal")?;
            let config = edit.config().clone();
            edit.insert_macro_definition(
                LinePosition::FirstIn(config.into()),
                MacroName::new("EXTRA").unwrap(),
                "a value",
            )?;
            let config = edit.config().clone();
            edit.insert_blank_line(LinePosition::LastIn(config.into()))?;
            let config = edit.config().clone();
            edit.insert_comment(LinePosition::FirstIn(config.into()), " first")
        })
        .unwrap();
    assert_eq!(
        result.to_string(),
        "# first\n${EXTRA}=a value\n${NEW}=changed\n\n/A\ncmdline: literal\n# repaired"
    );
    assert!(result.diagnostics().is_empty());
}

#[test]
fn rejects_macro_replacements_that_make_the_assembled_field_invalid() {
    let context = MacroContext::new("x86-64", "UEFI", "ia-32");
    for (source, field) in [
        ("cmdline: $${REMOVE}{ARCH", "macro replacement"),
        ("# $${ARCH}{", "macro replacement"),
        ("/$${REMOVE}{ARCH", "macro replacement"),
        ("$${REMOVE}{ARCH", "macro replacement"),
        ("${REMOVE}: value", "option key"),
    ] {
        let document = parse(source);
        let before = document.expand(&context).unwrap();
        let reference = document.config().macro_references().next().unwrap();
        let unchanged = rejected_edit(&document, EditError::InvalidText(field), |edit| {
            edit.replace_macro_reference(&reference, "")
        });
        assert_eq!(
            unchanged.expand(&context).unwrap().to_string(),
            before.to_string()
        );
    }
}

#[test]
fn macro_replacements_preserve_field_trivia_and_protect_title_depth() {
    let document = parse("\t/${TITLE} \r\n\tcmdline:\tpre-${ARCH}-post  \r\n");
    let updated = document
        .edit(|edit| {
            let title = edit.config().macro_references().next().unwrap();
            edit.replace_macro_reference(&title, "/literal")?;
            let arch = edit.config().macro_references().next().unwrap();
            edit.replace_macro_reference(&arch, "${LOADER_ARCH}")
        })
        .unwrap();
    assert_eq!(
        updated.to_string(),
        "\t/ /literal \r\n\tcmdline:\tpre-${LOADER_ARCH}-post  \r\n",
    );
    assert_eq!(entry_titles(&updated), ["/literal"]);
    assert!(updated.diagnostics().is_empty());
}

#[test]
fn copies_moves_and_removes_lines_across_scopes() {
    let document = parse("timeout: 2\r\n/A\r\nprotocol: linux\r\nmodule_path: a\r\n/B\r\n");
    let result = document
        .edit(|edit| {
            let a = edit.config().entries().next().unwrap();
            let b = edit.config().entries().nth(1).unwrap();
            let module = a.options_named("module_path").next().unwrap();
            edit.copy_line(&module.into(), LinePosition::LastIn(b.into()))?;
            let a = edit.config().entries().next().unwrap();
            let protocol = a.options_named("protocol").next().unwrap();
            let config = edit.config().clone();
            edit.move_line(&protocol.into(), LinePosition::FirstIn(config.into()))?;
            let a = edit.config().entries().next().unwrap();
            let module = a.options_named("module_path").next().unwrap();
            edit.remove_line(&module.into())
        })
        .unwrap();
    assert_eq!(
        result.to_string(),
        "protocol: linux\r\ntimeout: 2\r\n/A\r\n/B\r\nmodule_path: a\r\n"
    );
}

#[test]
fn edits_comment_indent_and_line_endings_by_typed_line() {
    let document = parse("# old\r\n/Entry\r\nprotocol: linux");
    let result = document
        .edit(|edit| {
            let Item::Line(Line::Comment(comment)) = edit.config().items().next().unwrap() else {
                panic!("expected a comment");
            };
            edit.set_comment_text(&comment, " new")?;
            let entry = edit.config().entries().next().unwrap();
            let header: Line = entry.header().into();
            assert_eq!(
                edit.set_line_ending(&header, None),
                Err(EditError::InvalidPlacement)
            );
            edit.set_line_ending(&header, Some(LineEnding::Lf))?;
            let entry = edit.config().entries().next().unwrap();
            let protocol = entry.options().next().unwrap();
            edit.set_indentation(&protocol.into(), "\t")?;
            let entry = edit.config().entries().next().unwrap();
            let protocol = entry.options().next().unwrap();
            edit.set_line_ending(&protocol.into(), Some(LineEnding::CrLf))
        })
        .unwrap();
    assert_eq!(result.to_string(), "# new\r\n/Entry\n\tprotocol: linux\r\n");
}

#[test]
fn rejects_line_endings_that_would_remove_physical_content() {
    let document = parse("/Test\n\n");
    let header = document.config().entries().next().unwrap().header().into();
    let Item::Line(blank @ Line::Blank(_)) = document.config().items().last().unwrap() else {
        panic!("expected an empty final line");
    };
    for line in [header, blank] {
        rejected_edit(&document, EditError::InvalidPlacement, |edit| {
            edit.set_line_ending(&line, None)
        });
    }

    let document = parse("# text\r\r\n");
    let Item::Line(line @ Line::Comment(_)) = document.config().items().next().unwrap() else {
        panic!("expected a comment");
    };
    rejected_edit(&document, EditError::InvalidText("line ending"), |edit| {
        edit.set_line_ending(&line, Some(LineEnding::Lf))
    });

    let document = parse("/Test\n");
    let header = document.config().entries().next().unwrap().header().into();
    let edited = document
        .edit(|edit| edit.set_line_ending(&header, None))
        .unwrap();
    assert_eq!(edited.to_string(), "/Test");
    assert!(
        Line::from(edited.config().entries().next().unwrap().header())
            .ending()
            .is_none()
    );
}

fn assert_first_comment(document: &Document, payload: &str, ending: &str) {
    let Item::Line(Line::Comment(comment)) = document.config().items().next().unwrap() else {
        panic!("expected a comment");
    };
    assert_eq!(comment.text().text().to_string(), payload);
    assert_eq!(Line::from(comment).ending().unwrap().text(), ending);
}

#[test]
fn crlf_conversion_preserves_a_bare_carriage_return() {
    let document = parse("# text\r");
    let Item::Line(line @ Line::Comment(_)) = document.config().items().next().unwrap() else {
        panic!("expected a comment");
    };
    let edited = document
        .edit(|edit| edit.set_line_ending(&line, Some(LineEnding::CrLf)))
        .unwrap();
    assert_eq!(edited.to_string(), "# text\r\r\n");
    assert_first_comment(&edited, " text\r", "\r\n");
}

#[test]
fn synthesized_separators_preserve_bare_carriage_returns() {
    let document = parse("# text\r");
    let inserted = document
        .edit(|edit| {
            edit.insert_entry(
                EntryPosition::LastChild(edit.config().clone().into()),
                EntryTitle::new("New").unwrap(),
                false,
            )
        })
        .unwrap();
    assert_eq!(inserted.to_string(), "# text\r\r\n/New");
    assert_first_comment(&inserted, " text\r", "\r\n");

    let document = parse("timeout: 1\n# text\r");
    let Item::Line(line @ Line::Comment(_)) = document.config().items().last().unwrap() else {
        panic!("expected a comment");
    };
    let position = LinePosition::FirstIn(document.config().clone().into());
    let copied = document
        .edit(|edit| edit.copy_line(&line, position.clone()))
        .unwrap();
    assert_eq!(copied.to_string(), "# text\r\r\ntimeout: 1\n# text\r");
    assert_first_comment(&copied, " text\r", "\r\n");
    let moved = document
        .edit(|edit| edit.move_line(&line, position))
        .unwrap();
    assert_eq!(moved.to_string(), "# text\r\r\ntimeout: 1\n");
    assert_first_comment(&moved, " text\r", "\r\n");
}

#[test]
fn rejects_stale_targets_cycles_and_excess_depth_atomically() {
    let original = parse("/A\n//Child\n/B\n");
    let a = original.config().entries().next().unwrap();
    let child = a.entries().next().unwrap();
    assert!(matches!(
        original.edit(|edit| edit.move_entry(&a, EntryPosition::LastChild(child.into()))),
        Err(EditError::InvalidPlacement)
    ));
    let aborted = original.edit(|edit| {
        edit.rename_entry(&a, EntryTitle::new("Changed").unwrap())?;
        edit.remove_entry(&a)
    });
    assert!(matches!(aborted, Err(EditError::StaleTarget)));
    assert_eq!(original.to_string(), "/A\n//Child\n/B\n");
    let other = parse("/A\n//Child\n/B\n");
    assert!(matches!(
        other.edit(|edit| edit.remove_entry(&a)),
        Err(EditError::StaleTarget)
    ));

    let mut source = String::new();
    for depth in 1..=64 {
        source.push_str(&format!("{}/A\n", "/".repeat(depth - 1)));
    }
    source.push_str("/B\n");
    let document = parse(&source);
    let mut deepest = document.config().entries().next().unwrap();
    while let Some(child) = deepest.entries().next() {
        deepest = child;
    }
    let b = document.config().entries().nth(1).unwrap();
    assert!(matches!(
        document.edit(|edit| edit.copy_entry(&b, EntryPosition::LastChild(deepest.into()))),
        Err(EditError::EntryTooDeep)
    ));
    assert_eq!(document.to_string(), source);
}

proptest! {
    #[test]
    fn arbitrary_utf8_round_trips(source in proptest::collection::vec(
        prop_oneof![
            any::<char>(),
            proptest::sample::select(vec!['\n', '\r', '\0', ' ', '\t', '/', '+', '#', ':', '$', '{', '}', '=']),
        ],
        0..300,
    )) {
        let source: String = source.into_iter().collect();
        let document = parse(&source);
        prop_assert_eq!(document.to_string(), source.as_str());
        for diagnostic in document.diagnostics() {
            let start = usize::from(diagnostic.range.start());
            let end = usize::from(diagnostic.range.end());
            prop_assert!(source.is_char_boundary(start) && source.is_char_boundary(end));
        }
    }

    #[test]
    fn generated_moves_keep_tree_and_body_consistent(
        body in proptest::collection::vec("[a-zA-Z0-9 ]{0,30}", 0..16),
        crlf in any::<bool>(),
        terminal in any::<bool>(),
    ) {
        let eol = if crlf { "\r\n" } else { "\n" };
        let mut source = format!("/A{eol}//Child{eol}");
        for value in &body {
            source.push_str(&format!("module_path: {value}{eol}"));
        }
        source.push_str("# stays above B");
        source.push_str(eol);
        source.push_str("/B");
        if terminal {
            source.push_str(eol);
        }
        let document = parse(&source);
        let moved = document.edit(|edit| {
            let a = edit.config().entries().next().unwrap();
            let b = edit.config().entries().nth(1).unwrap();
            edit.move_entry(&a, EntryPosition::LastChild(b.into()))
        }).unwrap();
        prop_assert!(moved.diagnostics().is_empty());
        let result = moved.to_string();
        let expected_prefix = format!("# stays above B{eol}/B{eol}//A{eol}///Child{eol}");
        prop_assert!(result.starts_with(&expected_prefix));
        let reparsed = parse(&result);
        prop_assert_eq!(reparsed.config().syntax().green(), moved.config().syntax().green());
        let b = moved.config().entries().next().unwrap();
        let child = b.entries().next().unwrap().entries().next().unwrap();
        let actual: Vec<_> = child.options_named("module_path").map(|option| option.value().text().to_string()).collect();
        let expected: Vec<_> = body.iter().map(|value| value.trim_matches(' ')).collect();
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn generated_edit_sequences_preserve_entry_order_and_parents(
        commands in proptest::collection::vec(0..4u8, 1..16),
    ) {
        let document = parse("${H}=/Generated\n/A\n//Child\n/B\n/Guarded\n${H}\n");
        let mut roots = ["A", "B", "Guarded"];
        let mut parent = "A";
        document.edit(|edit| {
            for command in commands {
                let source = edit.source().to_owned();
                let diagnostics = edit.diagnostics().to_vec();
                let entries: Vec<_> = edit.config().entries().collect();
                let a = entries.iter().find(|entry| title(entry) == "A").unwrap();
                let b = entries.iter().find(|entry| title(entry) == "B").unwrap();
                let child = entries.iter().find_map(|entry| entry.entries().next()).unwrap();
                match command {
                    0 => {
                        edit.move_entry(&child, EntryPosition::LastChild(a.clone().into()))?;
                        parent = "A";
                    }
                    1 => {
                        edit.move_entry(&child, EntryPosition::LastChild(b.clone().into()))?;
                        parent = "B";
                    }
                    2 => {
                        edit.move_entry(&entries[1], EntryPosition::Before(entries[0].clone()))?;
                        roots.swap(0, 1);
                    }
                    _ => {
                        let error = boundary_error(&source, "${H}\n", EntryBoundaryOrigin::Document);
                        assert_eq!(
                            edit.move_entry(&child, EntryPosition::LastChild(entries[2].clone().into())),
                            Err(error),
                        );
                        assert_eq!(edit.source(), source);
                        assert_eq!(edit.diagnostics(), diagnostics);
                        assert!(edit.config().entries().eq(entries));
                    }
                }
                let entries: Vec<_> = edit.config().entries().collect();
                assert_eq!(entries.iter().map(title).collect::<Vec<_>>(), roots);
                let children: Vec<_> = entries.iter().flat_map(Entry::entries).collect();
                assert_eq!(children.len(), 1);
                assert_eq!(title(&children[0]), "Child");
                assert_eq!(title(&children[0].parent().unwrap()), parent);
            }
            Ok(())
        }).unwrap();
    }
}

#[test]
fn whole_document_formatting_preserves_expansion_and_special_titles() {
    let source = concat!(
        "  timeout:5\r\n\n# keep this comment\n",
        "${PREFIX}=+\n/ ${PREFIX}Recovery\n",
        "protocol:linux\r\npath: boot():/kernel\n",
        "module_path:boot():/one\nmodule_path: boot():/two\n",
        "unknown:foo\ncmdline: root=a   b # keep\r\n",
        "/ /Recovery\n/ +Recovery\n#@note: unchanged\n",
        "${HEADER}=/+Directory\n${HEADER}\nprotocol:linux"
    );
    let targets = [
        "UEFI/x86-64/x86-64".parse().unwrap(),
        "BIOS/x86-64/ia-32".parse().unwrap(),
    ];
    let formatted = parse(source).formatted(&targets, &[]).unwrap();
    let text = formatted.to_string();
    assert_eq!(
        text,
        concat!(
            "timeout: 5\r\n\n# keep this comment\n",
            "${PREFIX}=+\n/ ${PREFIX}Recovery\n",
            "    protocol: linux\r\n    path: boot():/kernel\n",
            "    module_path: boot():/one\n    module_path: boot():/two\n",
            "    unknown: foo\n    cmdline: root=a   b # keep\r\n",
            "/ /Recovery\n/ +Recovery\n#@note: unchanged\n",
            "${HEADER}=/+Directory\n${HEADER}\nprotocol:linux"
        )
    );
    assert_eq!(
        text,
        formatted.formatted(&targets, &[]).unwrap().to_string()
    );
    assert!(parse("//Orphan\n").formatted(&[], &[]).is_err());
}

#[test]
fn formatting_preserves_children_of_macro_generated_headers() {
    let region = "${FOLDER}=/Group\n${FOLDER}\n//Linux\nprotocol:linux\npath:boot():/kernel\n";
    let doc = parse(&format!("{region}/Other\nprotocol:linux\n"));
    let target = "UEFI/x86-64/x86-64".parse().unwrap();
    for targets in [&[][..], &[target][..]] {
        let formatted = doc.formatted(targets, &[]).unwrap();
        assert_eq!(
            formatted.to_string(),
            format!("{region}/Other\n    protocol: linux\n")
        );
        assert_eq!(
            formatted.formatted(targets, &[]).unwrap().to_string(),
            formatted.to_string()
        );
        assert!(
            parse("${FOLDER}=/Group\n${FOLDER}\n///Orphan\n")
                .formatted(targets, &[])
                .is_err()
        );
    }
}
