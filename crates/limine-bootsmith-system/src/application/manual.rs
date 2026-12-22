use limine_bootsmith_core::deployment::{ConfiguredAssetRole, ManagedDigests};
use limine_config::{Document, EntryTitle, semantic::*};

use super::{
    Outcome,
    args::*,
    assets::BootFiles,
    entries::{protect_section, require_manual},
    inspection::{select, select_path},
};

pub(super) struct EditResult {
    pub candidate: Document,
    pub warnings: Vec<String>,
    pub implicit_default_changed: Vec<BootTarget>,
}

impl From<Document> for EditResult {
    fn from(candidate: Document) -> Self {
        Self {
            candidate,
            warnings: vec![],
            implicit_default_changed: Vec::new(),
        }
    }
}

impl From<MenuEditResult> for EditResult {
    fn from(result: MenuEditResult) -> Self {
        Self {
            candidate: result.document,
            warnings: vec![],
            implicit_default_changed: result.implicit_default_changed,
        }
    }
}

pub(super) fn edit(
    operation: &Operation,
    document: &Document,
    files: &mut BootFiles<'_>,
    target: BootTarget,
) -> Outcome<EditResult> {
    let context = files.context;
    edit_with(operation, document, context.scope, target, Some(files))
}
pub fn offline(
    operation: &Operation,
    document: &Document,
    targets: &[BootTarget],
) -> Outcome<(Document, Vec<String>)> {
    if !matches!(
        operation,
        Operation::Add(_) | Operation::Edit(_) | Operation::Remove { .. }
    ) {
        return Err("unsupported document edit".into());
    }
    let target = *targets
        .first()
        .ok_or("supply --target FIRMWARE/CPU/LOADER")?;
    let scope = if targets.len() == 1 {
        ValidationScope::Single(target)
    } else {
        ValidationScope::shared(targets.iter().copied())?
    };
    let result = edit_with(operation, document, &scope, target, None)?;

    Ok((result.candidate, result.warnings))
}
fn edit_with(
    operation: &Operation,
    document: &Document,
    scope: &ValidationScope,
    target: BootTarget,
    mut deployment: Option<&mut BootFiles<'_>>,
) -> Outcome<EditResult> {
    let offline = deployment.is_none();
    let mut resolve =
        |source: &super::AssetSource, role, targets: &[BootTarget]| -> Outcome<FileUri> {
            if let Some(files) = deployment.as_mut() {
                return files.file(source, role, targets);
            }
            match source {
                super::AssetSource::Uri(value) => Ok(value.parse()?),
                _ => Err("standalone edits require Limine URIs".into()),
            }
        };

    let view = document.semantic(target)?;
    let targets = scope.targets();
    let efi_targets = || {
        targets
            .iter()
            .copied()
            .filter(|target| target.firmware() == Firmware::Uefi)
            .collect::<Vec<_>>()
    };
    if offline && targets.len() > 1 {
        let selection = match operation {
            Operation::Edit(args) => Some(&args.selection),
            Operation::Remove { selection, .. } => Some(selection),
            _ => None,
        };
        let resolve_entry = |view: &SemanticConfig| -> Outcome<_> {
            if let Some(selected) = selection {
                Ok(Some(
                    select(view, selected.entry.as_ref(), selected.id.as_ref())?
                        .origin()
                        .line,
                ))
            } else if let Operation::Add(args) = operation
                && let Some(parent) = &args.parent
            {
                Ok(Some(select_path(view, parent)?.origin().line))
            } else {
                Ok(None)
            }
        };
        let primary = resolve_entry(&view)?;
        for &other in targets.iter().filter(|&&other| other != target) {
            if resolve_entry(&document.semantic(other)?)? != primary {
                return Err(format!("the selector names different source entries on {target} and {other}. Choose a shared entry").into());
            }
        }
    }
    let mut warnings = Vec::new();
    let mut result: EditResult = match operation {
        Operation::Add(args) => {
            let boot = if let Some(kernel) = &args.boot.kernel {
                let kernel = resolve(kernel, ConfiguredAssetRole::Kernel, targets)?;
                let initrds = args
                    .initrd
                    .iter()
                    .map(|source| resolve(source, ConfiguredAssetRole::Initrd, targets))
                    .collect::<Outcome<Vec<_>>>()?;
                let mut spec = LinuxSpec::new(kernel).with_initrds(initrds);
                if let Some(command) = &args.cmdline {
                    spec = spec.with_command_line(command.clone());
                }
                BootSpec::Linux(spec)
            } else {
                let image = resolve(
                    args.boot.efi.as_ref().ok_or("boot is required")?,
                    ConfiguredAssetRole::Efi,
                    &efi_targets(),
                )?;
                let mut spec = EfiChainloadSpec::new(image);
                if let Some(command) = &args.cmdline {
                    spec = spec.with_command_line(command.clone());
                }
                BootSpec::EfiChainload(spec)
            };
            let position = if let Some(parent) = &args.parent {
                EntryPlacement::LastChild(require_manual(document, select_path(&view, parent)?)?)
            } else {
                EntryPlacement::LastRoot
            };
            edit_entry(
                document,
                scope,
                EntryEdit::Insert {
                    position,
                    spec: EntrySpec::new(EntryTitle::new(&args.title)?, boot)?,
                },
                &(&args.options.default).into(),
            )?
            .into()
        }
        Operation::Edit(args) => {
            let entry = require_manual(
                document,
                select(
                    &view,
                    args.selection.entry.as_ref(),
                    args.selection.id.as_ref(),
                )?,
            )?;
            let fields = &args.fields;
            if let Some((_, id)) = super::inspection::managed_id(entry) {
                let mut warning = format!(
                    "The producer of {id} may regenerate its title and boot options on the next update."
                );
                if fields.cmdline.is_some() || fields.clear_cmdline {
                    warning.push_str(" For persistent extra arguments on packaged kernels, use cmdline.append in the kernel settings.");
                }
                warnings.push(warning);
            }
            let image_targets = || applicable_efi_targets(document, scope, entry);
            let boot = if let Some(file) = &fields.file {
                let (role, applicable) = match entry.kind() {
                    EntryKind::EfiChainload => (ConfiguredAssetRole::Efi, image_targets()?),
                    _ => (ConfiguredAssetRole::Kernel, targets.to_vec()),
                };
                BootPatch::ReplaceFile(resolve(file, role, &applicable)?)
            } else if let Some(kernel) = &fields.kernel {
                BootPatch::Linux {
                    kernel: resolve(kernel, ConfiguredAssetRole::Kernel, targets)?,
                }
            } else if let Some(image) = &fields.efi {
                BootPatch::EfiChainload {
                    image: resolve(image, ConfiguredAssetRole::Efi, &image_targets()?)?,
                }
            } else {
                BootPatch::Keep
            };
            let patch = EntryPatch {
                boot,
                initrds: field_patch(
                    if fields.initrd.is_empty() {
                        None
                    } else {
                        Some(
                            fields
                                .initrd
                                .iter()
                                .map(|source| resolve(source, ConfiguredAssetRole::Initrd, targets))
                                .collect::<Outcome<Vec<_>>>()?,
                        )
                    },
                    fields.clear_initrds,
                ),
                command_line: field_patch(fields.cmdline.clone(), fields.clear_cmdline),
            };
            let mut batch = EditBatch::new(document, scope)?;
            let anchor = batch.anchor(entry)?;
            if let Some(title) = &fields.title {
                batch.rename(anchor, EntryTitle::new(title)?)?;
            }
            if patch != EntryPatch::default() {
                batch.patch(anchor, &patch)?;
            }
            batch.finish(&(&args.options.default).into())?.into()
        }
        Operation::Remove { selection, options } => edit_entry(
            document,
            scope,
            EntryEdit::Remove(require_manual(
                document,
                select(&view, selection.entry.as_ref(), selection.id.as_ref())?,
            )?),
            &(&options.default).into(),
        )?
        .into(),
        Operation::Checksums(command) => {
            let (options, source) = match command {
                Checksums::Refresh { options, source } => {
                    (options, Some(DigestSource::from(*source)))
                }
                Checksums::Clear(options) => (options, None),
            };
            let views = scope
                .targets()
                .iter()
                .map(|&target| document.semantic(target))
                .collect::<Result<Vec<_>, _>>()?;
            let selection = &options.selection;
            let files: Vec<_> = if selection.all {
                views.iter().flat_map(SemanticConfig::files).collect()
            } else {
                select(&view, selection.entry.as_ref(), selection.id.as_ref())?
                    .file_occurrences()
                    .collect()
            };
            let files: Vec<_> = files
                .into_iter()
                .filter(|file| options.role.is_none_or(|role| file.role() == role.into()))
                .collect();
            if let Some(source) = source {
                let files_ctx = deployment.as_mut().ok_or("checksums require deployment")?;
                let location = files_ctx.location;
                let inventory = ManagedDigests::read(location.boot, location.config)?;
                super::checksums::apply(
                    document,
                    files_ctx.context,
                    &files,
                    source,
                    &inventory,
                    &mut files_ctx.dependencies,
                )?
                .into()
            } else {
                clear_digests(document, scope, &files)?.into()
            }
        }
        Operation::Menu(menu) => match menu {
            Menu::Move {
                selection,
                position,
                options,
            } => {
                let entry = require_manual(
                    document,
                    select(&view, selection.entry.as_ref(), selection.id.as_ref())?,
                )?;
                let position = if let Some(other) = &position.before {
                    EntryPlacement::Before(require_manual(document, select_path(&view, other)?)?)
                } else if let Some(other) = &position.after {
                    EntryPlacement::After(require_manual(document, select_path(&view, other)?)?)
                } else if let Some(parent) = &position.into {
                    EntryPlacement::LastChild(require_manual(
                        document,
                        select_path(&view, parent)?,
                    )?)
                } else {
                    EntryPlacement::LastRoot
                };
                let mut relative = match position {
                    EntryPlacement::Before(other)
                    | EntryPlacement::After(other)
                    | EntryPlacement::LastChild(other) => Some(other),
                    _ => None,
                };
                while let Some(other) = relative {
                    if other.origin().line == entry.origin().line {
                        return Err(
                            "choose a different destination outside the entry and its children"
                                .into(),
                        );
                    }
                    relative = other.parent();
                }
                edit_entry(
                    document,
                    scope,
                    EntryEdit::Move { entry, position },
                    &(&options.default).into(),
                )?
                .into()
            }
            Menu::Default { entry, .. } => {
                let policy = entry
                    .clone()
                    .map_or(DefaultPolicy::Clear, DefaultPolicy::Select);
                set_default(document, scope, &policy)?.into()
            }
            Menu::Timeout { seconds, clear, .. } => {
                set_timeout(document, scope, field_patch(*seconds, *clear))?.into()
            }
            Menu::Module {
                selection,
                index,
                action,
                options,
            } => {
                let entry = require_manual(
                    document,
                    select(&view, selection.entry.as_ref(), selection.id.as_ref())?,
                )?;
                let find = |index: usize| {
                    index
                        .checked_sub(1)
                        .and_then(|index| entry.modules().nth(index))
                        .ok_or(ValueError::Invalid("module index"))
                };
                let module = find(*index)?;
                let edit = if let Some(before) = action.before {
                    ModuleEdit::MoveBefore {
                        module,
                        before: find(before)?,
                    }
                } else if action.to_end {
                    ModuleEdit::MoveToEnd(module)
                } else {
                    ModuleEdit::Remove(module)
                };
                edit_modules(document, scope, edit, &(&options.default).into())?.into()
            }
        },
        _ => unreachable!("inspection and deployment use their own entry points"),
    };
    if matches!(
        operation,
        Operation::Add(_) | Operation::Menu(Menu::Move { .. })
    ) {
        result.candidate = protect_section(document, result.candidate)?;
    }
    if matches!(view.default_entry(), DefaultEntry::Absent) {
        result.candidate = crate::arch::protect_default(result.candidate)?;
    }
    if matches!(operation, Operation::Checksums(_)) {
        // The digest plan edits only the selected checksum spans, including
        // those in generated entries. Still reject malformed ownership markers.
        limine_bootsmith_core::ownership::section(&document.to_string())?;
    } else {
        limine_bootsmith_core::ownership::verify_section(document, &result.candidate)?;
    }
    if result.candidate.to_string() != document.to_string() {
        result.warnings = warnings;
    }
    Ok(result)
}

fn applicable_efi_targets(
    document: &Document,
    scope: &ValidationScope,
    selected: EntryRef<'_>,
) -> Outcome<Vec<BootTarget>> {
    let mut applicable = Vec::new();
    for &target in scope.targets() {
        if target.firmware() != Firmware::Uefi {
            continue;
        }
        let view = document.semantic(target)?;
        for entry in view
            .entries()
            .filter(|entry| entry.origin().line == selected.origin().line)
        {
            if entry.matches_target_conditions()? {
                applicable.push(target);
                break;
            }
        }
    }
    Ok(applicable)
}

fn field_patch<T>(value: Option<T>, clear: bool) -> FieldPatch<T> {
    value.map_or(
        if clear {
            FieldPatch::Clear
        } else {
            FieldPatch::Keep
        },
        FieldPatch::Set,
    )
}
