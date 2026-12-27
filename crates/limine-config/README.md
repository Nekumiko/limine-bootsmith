# limine-config

Parse, inspect and edit `limine.conf` in Rust. The parser retains comments,
indentation, line endings and malformed lines. A separate view evaluates
macros and boot options for a particular firmware, CPU and loader.

The library operates on text in memory. You supply the bytes, choose the boot
targets and decide whether to save the result. It needs no mounted ESP,
installed bootloader, kernel generator or elevated privileges.

## Use the crate

From another workspace member add `limine-config.workspace = true` under
`[dependencies]`. From a separate project, use a local path to this checkout.

```toml
[dependencies]
limine-config = { path = "../limine-bootsmith/crates/limine-config" }
```

From the repository root, run `cargo doc -p limine-config --no-deps --open`
for the API reference or `cargo test -p limine-config` for the tests and
examples. The workspace requires Rust 1.100.1 or later.

## Choose a starting point

| Task | API |
| --- | --- |
| Report errors in a byte buffer | `check::check` |
| Read the exact text the author wrote | `Document::parse`, `Config`, `Line`, `Template` |
| Expand macros without interpreting options | `Document::expand`, `MacroContext` |
| Find the default, kernel or files for a target | `Document::semantic`, `semantic::SemanticConfig` |
| Change a specific source field | `Document::edit`, `Editor` |
| Change menu structure and preserve the default | `semantic::edit_entry`, `semantic::EditBatch` |
| Change checksum suffixes | `semantic::DigestEdits` |
| Normalize whitespace | `Document::formatted` |

## Check a buffer

The static checker models Limine 12.11.3. Use `SyntaxOnly` when you have
no target information. Semantic checks need the environments that consume
the file. A target string lists firmware, CPU and loader architecture in
that order. Check support separately when accepting user input.

```rust
use limine_config::check::{check, CheckMode, Severity};
use limine_config::semantic::BootTarget;

let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
assert!(target.is_supported());
let report = check(b"/Rescue\nprotocol: linux\npath: boot():/vmlinuz\n",
                   CheckMode::Semantic(&[target]));
assert!(report.diagnostics.iter().all(|d| d.finding.severity != Severity::Error));

let invalid = check(&[0xff], CheckMode::SyntaxOnly);
assert!(invalid.source.is_none());
assert_eq!(invalid.diagnostics[0].finding.code, "invalid_utf8");
```

A finding carries a code, severity, message and optional byte span. Related
spans can identify a macro definition behind the offending option. Matching
findings across targets share a diagnostic. Static checks do not read files,
verify their contents or attempt a boot.

## Read and edit source

Parsing succeeds even when the source needs repair. Inspect `diagnostics()`
before relying on the structure. The parse error returned through `Result`
means that the text exceeded the tree's 32-bit size limit.

```rust
use limine_config::Document;

let source = "# Keep this comment\r\n/Rescue\r\n    Protocol: linux\r\n    path: boot():/old\r\n";
let doc = Document::parse(source).unwrap();
assert!(doc.diagnostics().is_empty());
let updated = doc.edit(|editor| {
    let entry = editor.config().entries().next().unwrap();
    let path = entry.options_named("PATH").next().unwrap();
    editor.set_option_value(&path, "boot():/new")
}).unwrap();
assert_eq!(updated.to_string(), source.replace("/old", "/new"));
assert_eq!(doc.to_string(), source);
assert_ne!(doc.revision(), updated.revision());
```

`Config::entries` and `Entry::entries` visit direct children. Use `items()`
to include lines between entries. `Template::parts` distinguishes literal
tokens, references and invalid text. Import `AstNode` to access the Rowan
tree through `syntax()`. Ranges are half-open byte offsets in the snapshot
that produced them.

Each successful editor operation reparses the working text. Look up nodes
again through `editor.config()` before the next change. Returning an error
from the closure discards the candidate. A source edit can change every
target that reads the file, including targets you have never evaluated.

## Inspect the effective menu

```rust
use limine_config::Document;
use limine_config::semantic::{BootTarget, EntryKind};

let doc = Document::parse("/Linux\nprotocol: linux\npath: boot():/vmlinuz-${ARCH}\n").unwrap();
let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
let view = doc.semantic(target).unwrap();
let linux = view.roots().next().unwrap();
assert_eq!(linux.kind(), EntryKind::Linux);
let kernel = linux.kernel().unwrap().unwrap();
assert_eq!(kernel.value.uri().path(), "/vmlinuz-x86-64");
assert!(!kernel.origin.macros.is_empty());
assert!(doc.to_string().contains("${ARCH}"));
```

`entries()` includes descendants. `visible_rows()` accounts for collapsed
directories. Use `path_for` to obtain an escaped selector for this view.
Duplicate titles can change indices after a move. `default_entry()`
distinguishes an absent default from an unresolved explicit selector.
Use `default_row()` to also resolve selectors pointing to a directory.
For an absent default, inspect the first row from `visible_rows()`.
`autoboot_timeout()` returns the effective countdown including the loader default.

`OptionOccurrence::status` distinguishes effective, shadowed, ignored and
uninterpreted options. A fallible optional field such as `kernel()` can
be absent, present or invalid. Propagate its error before handling absence.

`Origin` maps expanded values to source lines, macro uses and definitions.
Do not use offsets in expanded text to splice the original source. A Limine
option's 4095-byte prefix can even end inside a UTF-8 character.
Expansion defaults to a 16 MiB budget. Use `semantic_with_limit` to set a
different bound.

## Change a shared menu

Supply every affected target. A shared scope requires at least two distinct
targets. For one environment use `ValidationScope::Single(target)`.

```rust
use limine_config::{Document, EntryTitle};
use limine_config::semantic::{edit_entry, DefaultPolicy, EntryEdit, ValidationScope};

let doc = Document::parse("/Linux\nprotocol: linux\npath: boot():/linux\n").unwrap();
let x86 = "UEFI/x86-64/x86-64".parse().unwrap();
let arm = "UEFI/aarch64/aarch64".parse().unwrap();
let scope = ValidationScope::shared([x86, arm]).unwrap();
let view = doc.semantic(x86).unwrap();
let change = EntryEdit::Rename {
    entry: view.roots().next().unwrap(),
    title: EntryTitle::new("Rescue").unwrap(),
};
let result = edit_entry(&doc, &scope, change, &DefaultPolicy::Preserve).unwrap();
for target in scope.targets() {
    let menu = result.document.semantic(*target).unwrap();
    assert_eq!(menu.roots().next().unwrap().title(), "Rescue");
}
```

For several changes, create an `EditBatch`, obtain batch-local anchors and
call `finish` with a default policy. Use `EntrySpec` to construct a new
entry and `EntryPatch` to change individual fields. `FieldPatch` distinguishes
keeping a field, setting a value and clearing it. Check
`implicit_default_changed` after structural edits. If an edit conflicts
across targets, inspect the reported environments and the authored source
before retrying.

## Work with file references

```rust
use limine_config::semantic::{Compression, FileUri};

let uri: FileUri = "boot():/vmlinuz".parse().unwrap();
assert_eq!(uri.path().as_str(), "/vmlinuz");
assert_eq!(uri.compression(), Compression::None);
assert!(uri.digest().is_none());
```

`SemanticConfig::files` yields occurrences, including global assets.
Use `strict()` for a validated URI. For repair, inspect `authored_digest()`
to distinguish missing, valid and malformed suffixes. A syntactically valid
digest says nothing about the bytes on disk.

To update checksums, prepare `DigestEdits` on the current document and scope.
Choose `DigestSource::Literal` for literal suffixes, `UseSite` to replace a
reference locally or `SharedDefinition` to edit the definition across uses.
Resolve each planned file in its own target environment, compute its digest
and pass the values to `apply` in `files()` order. Rebuild the plan if the
document revision changes. The caller must also recheck file and volume
identity if they can change between reading and publishing.

## Format a document

```rust
use limine_config::Document;

let doc = Document::parse("/Linux\nprotocol:linux\npath: boot():/linux\n").unwrap();
let targets = ["UEFI/x86-64/x86-64".parse().unwrap()];
let formatted = doc.formatted(&targets, &[]).unwrap();
assert_eq!(formatted.formatted(&targets, &[]).unwrap().to_string(), formatted.to_string());
```

Pass protected source byte ranges as the second argument. With targets,
formatting compares the expanded menus and rejects changes it cannot prove
equivalent. With an empty target list it limits edits to literal separators.
Save the returned text only after checking that the destination still
contains the source you read.

## License

MIT, under the workspace license.
