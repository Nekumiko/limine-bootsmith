use std::collections::HashSet;

use super::super::semantic::{
    Architecture, EntryKind, EntryRef, FileOccurrence, FileRole, Firmware, IgnoreReason,
    OptionDisposition, OptionOccurrence, SemanticConfig, SemanticErrorKind, Timeout, UriError,
    architecture_tokens, read_unsigned,
};
use super::{Finding, Findings, Severity, uri};

pub(super) fn check(view: &SemanticConfig, findings: &mut Findings<'_>) {
    lint_options(view.globals(), findings);
    if let Some(option) = view.global(&["timeout"]) {
        lint_timeout(view, option, findings);
    }

    let global_dtb = view.global(&["global_dtb"]);
    let riscv = view.target().loader() == Architecture::Riscv64;
    let global_dtb_ok = global_dtb
        .is_none_or(|option| !riscv || check_uri(option, ResourceUse::Required, findings));
    for file in view.global_files() {
        if findings.verifying {
            check_file_syntax(file, findings);
        }
        if matches!(file.role(), FileRole::Wallpaper | FileRole::Font) {
            check_uri(file.option(), ResourceUse::MenuDecoration, findings);
        }
    }

    let mut bootable = HashSet::new();
    for entry in view.entries() {
        if entry.is_directory() {
            lint_options(entry.options(), findings);
        } else {
            check_conditions(entry, findings);
            match entry.visible() {
                Ok(true) => {
                    lint_options(entry.options(), findings);
                    if findings.verifying {
                        for file in entry.file_occurrences() {
                            check_file_syntax(file, findings);
                        }
                    }
                    if check_leaf(entry, global_dtb, riscv, findings) {
                        bootable.insert(entry.source_line());
                    }
                }
                Err(error)
                    if entry.kind() == EntryKind::InvalidProtocol
                        && entry
                            .lookup(&["protocol"])
                            .is_some_and(|option| option.origin() == error.origin) =>
                {
                    findings.add(entry_context(
                        Finding::new("invalid_protocol", Severity::Error, error.kind.to_string())
                            .with_origin(error.origin),
                        entry,
                    ));
                }
                _ => {}
            }
        }
    }
    if bootable.is_empty() {
        findings.add(Finding::new(
            "no_bootable_entries",
            Severity::Warning,
            "menu has no visible bootable entries",
        ));
    }
    check_autoboot(view, &bootable, global_dtb_ok, findings);
}

fn check_conditions(entry: EntryRef<'_>, findings: &mut Findings<'_>) {
    for key in ["if_fw_type", "if_arch", "if_loader_arch"] {
        let Some(option) = entry.lookup(&[key]) else {
            continue;
        };
        let text = match option.text() {
            Ok(text) => text,
            Err(error) => {
                findings.add(entry_context(
                    Finding::new(
                        "invalid_condition",
                        Severity::Error,
                        format!("{key}: {}", error.kind),
                    )
                    .with_origin(error.origin),
                    entry,
                ));
                continue;
            }
        };
        let invalid = if key == "if_fw_type" {
            text.parse::<Firmware>()
                .is_err()
                .then_some(text)
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            let mut tokens = architecture_tokens(text).peekable();
            if tokens.peek().is_none() {
                vec![text]
            } else {
                tokens
                    .filter(|token| token.parse::<Architecture>().is_err())
                    .collect()
            }
        };
        if !invalid.is_empty() {
            findings.add(on_option(
                "unknown_condition_value",
                Severity::Warning,
                format!("{key} contains values that match no Limine target: {invalid:?}"),
                option,
            ));
        }
    }
}

fn check_leaf(
    entry: EntryRef<'_>,
    global_dtb: Option<OptionOccurrence<'_>>,
    riscv: bool,
    findings: &mut Findings<'_>,
) -> bool {
    let protocol = entry.lookup(&["protocol"]);
    let kind = entry.kind();
    match kind {
        EntryKind::Unspecified => {
            findings.add(
                Finding::new(
                    "missing_protocol",
                    Severity::Error,
                    "boot entry requires protocol",
                )
                .with_origin(entry.origin()),
            );
            return false;
        }
        EntryKind::Unsupported(name) => {
            findings.add(on_option(
                "unsupported_protocol",
                Severity::Error,
                format!("Limine v12.11.3 does not dispatch protocol {name:?}"),
                protocol.expect("protocol occurrence"),
            ));
            return false;
        }
        EntryKind::Multiboot1 | EntryKind::Multiboot2
            if !matches!(
                entry.target().loader(),
                Architecture::X86_64 | Architecture::Ia32
            ) =>
        {
            let option = protocol.expect("protocol occurrence");
            findings.add(on_option(
                "unsupported_protocol",
                Severity::Error,
                format!(
                    "protocol {:?} requires an x86 loader",
                    option.expanded_value()
                ),
                option,
            ));
            return false;
        }
        _ => {}
    }

    let required = match kind {
        EntryKind::Linux | EntryKind::Limine | EntryKind::Multiboot1 | EntryKind::Multiboot2 => {
            Some((
                &["path", "kernel_path"][..],
                "a kernel URI in path or kernel_path",
            ))
        }
        EntryKind::EfiChainload => Some((
            &["path", "image_path"][..],
            "an EFI image URI in path or image_path",
        )),
        EntryKind::EfiBootEntry => Some((&["entry"][..], "a firmware entry name in entry")),
        _ => None,
    };
    let mut usable = true;
    if let Some((aliases, description)) = required {
        match entry.lookup(aliases) {
            None => {
                findings.add(entry_context(
                    Finding::new(
                        "missing_required_option",
                        Severity::Error,
                        format!("boot entry requires {description}"),
                    )
                    .with_origin(protocol.expect("protocol occurrence").origin()),
                    entry,
                ));
                usable = false;
            }
            Some(option) if kind == EntryKind::EfiBootEntry => match option.text() {
                Err(error) => {
                    findings.add(on_option(
                        "invalid_entry_name",
                        Severity::Error,
                        error.kind.to_string(),
                        option,
                    ));
                    usable = false;
                }
                Ok("") => findings.add(on_option(
                    "empty_entry_name",
                    Severity::Warning,
                    "an empty entry name can only match an empty firmware description",
                    option,
                )),
                Ok(_) => {}
            },
            Some(_) => {}
        }
    }

    if kind == EntryKind::BiosChainload {
        usable &= check_bios_fields(entry, findings);
    }
    for file in entry.file_occurrences() {
        let usage = match file.role() {
            FileRole::Kernel | FileRole::Initrd | FileRole::Module | FileRole::EfiImage => {
                ResourceUse::Required
            }
            FileRole::DeviceTree if kind == EntryKind::Limine && !riscv => {
                ResourceUse::ConditionalDtb
            }
            FileRole::DeviceTree => ResourceUse::Required,
            _ => continue,
        };
        usable &= check_uri(file.option(), usage, findings);
    }
    if !riscv
        && entry.can_use_device_tree()
        && entry.lookup(&["dtb_path"]).is_none()
        && let Some(option) = global_dtb
    {
        let usage = if kind == EntryKind::Linux {
            ResourceUse::Required
        } else {
            ResourceUse::ConditionalDtb
        };
        usable &= check_uri(option, usage, findings);
    }
    usable
}

fn check_bios_fields(entry: EntryRef<'_>, findings: &mut Findings<'_>) -> bool {
    let mut valid = true;
    for (key, minimum) in [("drive", 1), ("partition", 0)] {
        let Some(option) = entry.lookup(&[key]) else {
            continue;
        };
        let (value, whole) = read_unsigned(option.effective_bytes(), 10);
        if !(minimum..=256).contains(&value) {
            findings.add(on_option(
                "invalid_bios_coordinate",
                Severity::Error,
                format!("{key} resolves to {value}, outside the range {minimum}–256"),
                option,
            ));
            valid = false;
        } else if !whole {
            findings.add(on_option(
                "bios_coordinate_coercion",
                Severity::Warning,
                format!(
                    "Limine reads {key} value {:?} as {value}",
                    option.expanded_value()
                ),
                option,
            ));
        }
    }
    if let Some(option) = entry.lookup(&["gpt_guid", "gpt_uuid"]) {
        if !uri::guid(option.effective_bytes()) {
            findings.add(on_option(
                "invalid_bios_guid",
                Severity::Error,
                format!(
                    "BIOS GPT identifier {:?} must use 8-4-4-4-12 hexadecimal GUID syntax",
                    option.expanded_value()
                ),
                option,
            ));
            valid = false;
        }
    } else if let Some(option) = entry.lookup(&["mbr_id"]) {
        let (value, whole) = read_unsigned(option.effective_bytes(), 16);
        let id = value as u32;
        if !whole || value != u64::from(id) {
            findings.add(on_option(
                "bios_mbr_id_coercion",
                Severity::Warning,
                format!(
                    "Limine reads mbr_id value {:?} as {id:08x}",
                    option.expanded_value()
                ),
                option,
            ));
        }
    }
    valid
}

// Verification requires a usable locator and digest even for resources
// Limine can skip. Use the same parsed occurrence as the disk resolver.
fn check_file_syntax(file: FileOccurrence<'_>, findings: &mut Findings<'_>) {
    if let Err(error) = file.strict() {
        let code = match error.kind {
            SemanticErrorKind::Uri(UriError::Digest) => "invalid_digest",
            _ => "invalid_uri",
        };
        let option = file.option();
        let finding = Finding::new(
            code,
            Severity::Error,
            format!("{}: {}", option.key(), error.kind),
        )
        .with_origin(error.origin);
        findings.add(with_entry(finding, option));
    }
}

enum ResourceUse {
    Required,
    MenuDecoration,
    ConditionalDtb,
}

fn check_uri(
    option: OptionOccurrence<'_>,
    usage: ResourceUse,
    findings: &mut Findings<'_>,
) -> bool {
    let Some(issue) = uri::inspect(option.effective_bytes()) else {
        return true;
    };
    let (severity, consequence) = if issue.rejected {
        match usage {
            ResourceUse::Required => (Severity::Error, ""),
            ResourceUse::MenuDecoration => (Severity::Warning, " (Limine can skip this resource)"),
            ResourceUse::ConditionalDtb => (
                Severity::Warning,
                " (boot can fail if the kernel needs this device tree)",
            ),
        }
    } else {
        (Severity::Warning, "")
    };
    // Keep the bootability decision independent from verification severity.
    // The strict diagnostic already carries this occurrence's source origin.
    if findings.verifying && option.file().is_some_and(|file| file.strict().is_err()) {
        return severity != Severity::Error;
    }
    let origin = issue
        .span
        .map_or_else(|| option.origin(), |span| option.value_origin(span));
    let finding = Finding::new(
        issue.code,
        severity,
        format!(
            "{} URI {:?}: {}{consequence}",
            option.key(),
            String::from_utf8_lossy(option.effective_bytes()),
            issue.message
        ),
    )
    .with_origin(origin);
    findings.add(with_entry(finding, option));
    severity != Severity::Error
}

fn check_autoboot(
    view: &SemanticConfig,
    bootable: &HashSet<usize>,
    global_resources_valid: bool,
    findings: &mut Findings<'_>,
) {
    let default = view.global(&["default_entry"]);
    let selected = if let Some(option) = default {
        let selector = view.configured_selector(option).ok().flatten();
        let row = selector
            .map(|selector| view.lookup_entry(&selector))
            .transpose();
        match row {
            Ok(Some(Some(entry))) => Some(entry),
            Err(_) => return, // The visibility error is reported at its own location.
            _ => {
                findings.add(on_option("unresolved_default", Severity::Warning,
                    format!("default_entry {:?} selects no visible row. Use #N for duplicate sibling titles, starting at '#0'.",
                        option.expanded_value()), option));
                return;
            }
        }
    } else {
        match view.visible_rows().next().transpose() {
            Ok(entry) => entry,
            Err(_) => return,
        }
    };
    if !global_resources_valid || view.autoboot_timeout() == Timeout::Disabled {
        return;
    }
    if let Some(entry) = selected {
        let reason = if entry.is_directory() {
            "selects a directory"
        } else if bootable.contains(&entry.source_line()) {
            return;
        } else {
            "selects an unusable entry"
        };
        let chosen = default.map_or_else(
            || "the first visible row".into(),
            |option| format!("default_entry {:?}", option.expanded_value()),
        );
        let mut finding = Finding::new(
            "autoboot_unavailable",
            Severity::Warning,
            format!(
                "{chosen} {reason} named {:?}, so configured autoboot cannot run",
                entry.title()
            ),
        );
        finding = if let Some(option) = default {
            entry_context(finding.with_origin(option.origin()), entry)
        } else {
            finding.with_origin(entry.origin())
        };
        findings.add(finding);
    } else {
        findings.add(Finding::new(
            "autoboot_unavailable",
            Severity::Warning,
            "configured autoboot has no visible row to select",
        ));
    }
}

fn lint_timeout(view: &SemanticConfig, option: OptionOccurrence<'_>, findings: &mut Findings<'_>) {
    let timeout = view.autoboot_timeout();
    let text = option.text().ok();
    if text.and_then(|text| text.parse::<Timeout>().ok()) != Some(timeout)
        || option.expanded_value().len() != option.effective_bytes().len()
    {
        findings.add(on_option(
            "timeout_coercion",
            Severity::Warning,
            format!(
                "Limine reads timeout {:?} as {timeout}",
                option.expanded_value()
            ),
            option,
        ));
    }
}

fn entry_context(finding: Finding, entry: EntryRef<'_>) -> Finding {
    let origin = entry.origin();
    let span = origin.literal.unwrap_or(origin.line);
    if finding.span == Some(span) {
        finding
    } else {
        finding.related("entry header", span)
    }
}

fn on_option(
    code: &'static str,
    severity: Severity,
    message: impl Into<String>,
    option: OptionOccurrence<'_>,
) -> Finding {
    with_entry(
        Finding::new(code, severity, message).with_origin(option.origin()),
        option,
    )
}

fn with_entry(finding: Finding, option: OptionOccurrence<'_>) -> Finding {
    match option.entry() {
        Some(entry) => entry_context(finding, entry),
        None => finding,
    }
}

fn lint_options<'a>(
    options: impl Iterator<Item = OptionOccurrence<'a>>,
    findings: &mut Findings<'_>,
) {
    for option in options {
        match option.disposition() {
            OptionDisposition::Shadowed(winner) => {
                let origin = winner.key_origin();
                let finding = on_option(
                    "shadowed_option",
                    Severity::Warning,
                    format!("{} is shadowed by effective {}", option.key(), winner.key()),
                    option,
                );
                findings.add(
                    finding.related("effective option", origin.literal.unwrap_or(origin.line)),
                );
            }
            OptionDisposition::Ignored(reason) => {
                let (code, message) = match reason {
                    IgnoreReason::GlobalInEntry => {
                        ("ignored_option", "is a global option inside an entry")
                    }
                    IgnoreReason::EntryInGlobal => ("ignored_option", "requires an entry scope"),
                    IgnoreReason::Protocol => ("ignored_option", "is ignored for this entry"),
                    IgnoreReason::UnboundModule => (
                        "unbound_module_string",
                        "has no preceding module_path to bind to",
                    ),
                };
                findings.add(on_option(
                    code,
                    Severity::Warning,
                    format!("{} {message}", option.key()),
                    option,
                ));
            }
            _ => {}
        }
    }
}
