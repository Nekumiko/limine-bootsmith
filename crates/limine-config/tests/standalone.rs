use limine_config::{
    Document, EntryTitle,
    semantic::{BootTarget, DefaultPolicy, EntryEdit, EntryPlacement, ValidationScope, edit_entry},
};

#[test]
fn parses_and_edits_without_the_application_crate() {
    let source = "# Keep this comment\r\n/Group\r\n//First\r\nprotocol: linux\r\npath: boot():/kernel\r\n/Second\r\nprotocol: linux\r\npath: boot():/other\r\n";
    let config = Document::parse(source).unwrap();
    assert_eq!(config.to_string(), source);
    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);
    let view = config.semantic(target).unwrap();
    let first = view
        .lookup_entry(&"Group/First".parse().unwrap())
        .unwrap()
        .unwrap();
    let group = first.parent().unwrap();
    let second = view
        .lookup_entry(&"Second".parse().unwrap())
        .unwrap()
        .unwrap();
    let moved = edit_entry(
        &config,
        &scope,
        EntryEdit::Move {
            entry: second,
            position: EntryPlacement::LastChild(group),
        },
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    let moved_view = moved.semantic(target).unwrap();
    let second = moved_view
        .lookup_entry(&"Group/Second".parse().unwrap())
        .unwrap()
        .unwrap();
    let renamed = edit_entry(
        &moved,
        &scope,
        EntryEdit::Rename {
            entry: second,
            title: EntryTitle::new("Renamed").unwrap(),
        },
        &DefaultPolicy::Preserve,
    )
    .unwrap()
    .document;
    assert!(renamed.to_string().contains("//Renamed\r\n"));
    assert!(renamed.to_string().starts_with("# Keep this comment\r\n"));
    assert!(
        edit_entry(
            &renamed,
            &scope,
            EntryEdit::Remove(first),
            &DefaultPolicy::Preserve
        )
        .is_err()
    );
}

#[test]
#[ignore = "manual timing on the release toolchain"]
fn semantic_edit_scaling() {
    use std::fmt::Write as _;
    use std::hint::black_box;
    use std::time::Instant;

    use limine_config::semantic::EditBatch;

    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);
    for rows in [250, 3_000] {
        let mut source = String::new();
        for row in 0..rows {
            writeln!(
                source,
                "/Entry {row}\nprotocol: linux\npath: boot():/kernel"
            )
            .unwrap();
        }
        let current = Document::parse(&source).unwrap();
        let view = current.semantic(target).unwrap();
        let middle = view.entries().nth(rows / 2).unwrap();
        let started = Instant::now();
        for _ in 0..5 {
            black_box(
                edit_entry(
                    &current,
                    &scope,
                    EntryEdit::Rename {
                        entry: middle,
                        title: EntryTitle::new("Updated").unwrap(),
                    },
                    &DefaultPolicy::Preserve,
                )
                .unwrap(),
            );
        }
        let rename = started.elapsed() / 5;
        let started = Instant::now();
        for _ in 0..5 {
            let mut batch = EditBatch::new(&current, &scope).unwrap();
            let anchors = view
                .entries()
                .skip(rows / 2)
                .take(8)
                .map(|entry| batch.anchor(entry).unwrap())
                .collect::<Vec<_>>();
            for (index, anchor) in anchors.into_iter().enumerate() {
                batch
                    .rename(
                        anchor,
                        EntryTitle::new(&format!("Updated {index}")).unwrap(),
                    )
                    .unwrap();
            }
            black_box(batch.finish(&DefaultPolicy::Preserve).unwrap());
        }
        let batch = started.elapsed() / 5;
        println!("{rows:>4} rows | single rename {rename:?} | eight renames {batch:?}");
    }
}

#[test]
fn bulk_selectors_count_visible_duplicates_in_large_menus() {
    let source = format!(
        "/Group/Path\n//Same#name\nprotocol: efi_boot_entry\nentry: Hidden\n{}",
        "//Same#name\nprotocol: linux\npath: boot():/kernel\n".repeat(8000)
    );
    let target: BootTarget = "BIOS/x86-64/ia-32".parse().unwrap();
    let view = Document::parse(&source).unwrap().semantic(target).unwrap();
    let mut selectors = view.entry_selectors().map(|(_, selector)| selector);
    assert_eq!(
        selectors.next().unwrap().unwrap().to_string(),
        r"Group\/Path"
    );
    assert!(selectors.next().unwrap().is_none());
    assert_eq!(
        selectors.next().unwrap().unwrap().to_string(),
        r"Group\/Path/Same\#name"
    );
    let last = selectors.last().unwrap().unwrap();
    assert_eq!(last.to_string(), r"Group\/Path/Same\#name#7999");
    assert_eq!(
        view.lookup_entry(&last).unwrap().unwrap().origin(),
        view.entries().last().unwrap().origin()
    );
}

#[test]
fn annotations_move_with_entries_and_do_not_consume_boundary_notes() {
    use limine_config::semantic::EditBatch;
    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);
    let document = Document::parse("/Group\r\n    #@owner group\r\n//First\r\n    #@owner first\r\n# Keep here\r\n//Second\r\n    #@owner second").unwrap();
    let mut batch = EditBatch::new(&document, &scope).unwrap();
    let view = document.semantic(target).unwrap();
    let mut entries = view.entries();
    let group = entries.next().unwrap();
    let first = entries.next().unwrap();
    let second = entries.next().unwrap();
    assert_eq!(group.annotations().next().unwrap().value, "owner group");
    let first = batch.anchor(first).unwrap();
    let second = batch.anchor(second).unwrap();
    batch.move_to(first, EntryPlacement::After(second)).unwrap();
    let moved = batch.finish(&DefaultPolicy::Preserve).unwrap().document;
    let source = moved.to_string();
    assert!(
        source.contains(
            "# Keep here\r\n//Second\r\n    #@owner second\r\n//First\r\n    #@owner first"
        ),
        "{source:?}"
    );
    let view = moved.semantic(target).unwrap();
    let mut batch = EditBatch::new(&moved, &scope).unwrap();
    let first = batch.anchor(view.entries().last().unwrap()).unwrap();
    batch.remove(first).unwrap();
    let result = batch.finish(&DefaultPolicy::Preserve).unwrap().document;
    assert!(!result.to_string().contains("owner first"));
    assert!(result.to_string().contains("# Keep here"));
}
