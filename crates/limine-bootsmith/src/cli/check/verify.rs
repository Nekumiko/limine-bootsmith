use std::{collections::HashMap, rc::Rc};

use limine_bootsmith_system::application::{
    settings::Settings,
    verification::{self, Coverage, Problem},
};
use limine_config::{
    TextRange,
    check::{CheckDiagnostic, CheckReport, Finding, Severity},
    semantic::{BootTarget, FileRole},
};
use serde::Serialize;

use super::{JsonSpan, Outcome, read_file, terminal};
use crate::cli::inspection::{MenuDefault, cli_path};

#[derive(Serialize)]
pub(super) struct Verification {
    pub defaults: Vec<TargetDefault>,
    pub coverage: Coverage,
    #[serde(skip)]
    pub issues: Vec<(CheckDiagnostic, Vec<Reference>)>,
}

#[derive(Serialize)]
pub(super) struct TargetDefault {
    #[serde(serialize_with = "serialize_target")]
    pub target: BootTarget,
    #[serde(flatten)]
    pub selection: MenuDefault,
}

#[derive(Serialize)]
pub(super) struct Reference {
    #[serde(serialize_with = "serialize_target")]
    target: BootTarget,
    entry: Option<Rc<str>>,
    uri: Rc<str>,
    role: &'static str,
    is_default: bool,
    #[serde(serialize_with = "serialize_span")]
    span: TextRange,
}

fn serialize_target<S: serde::Serializer>(
    target: &BootTarget,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(target)
}

fn serialize_span<S: serde::Serializer>(
    span: &TextRange,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    JsonSpan::from(*span).serialize(serializer)
}

impl Reference {
    pub fn display(&self, multiple_targets: bool, line_breaks: &[usize]) -> String {
        let mut name = self
            .entry
            .as_deref()
            .map_or_else(|| "Global".into(), terminal);
        if self.is_default {
            name.push_str(" (default)");
        }
        name.push_str(" · ");
        name.push_str(self.role);
        if multiple_targets {
            name.push_str(" · ");
            name.push_str(&self.target.to_string());
        }
        let line =
            1 + line_breaks.partition_point(|&offset| offset < usize::from(self.span.start()));
        format!("{name} · line {line}")
    }
}

fn role(role: FileRole) -> &'static str {
    match role {
        FileRole::Kernel => "kernel",
        FileRole::Initrd => "initramfs",
        FileRole::Module => "module",
        FileRole::EfiImage => "EFI image",
        FileRole::RecoveryAddon => "recovery add-on",
        FileRole::DeviceTree => "device tree",
        FileRole::Wallpaper => "wallpaper",
        FileRole::Font => "font",
        _ => "file",
    }
}

fn describe(problem: Problem, path: &str) -> (&'static str, Severity, String) {
    use Severity::{Error, Warning};
    match problem {
        Problem::Remote => (
            "remote_file",
            Warning,
            format!("{path} is remote and was not verified"),
        ),
        Problem::Missing { managed } => {
            let advice = if managed {
                "Rebuild or redeploy it from the original source"
            } else {
                "Restore the file or correct the menu path"
            };
            (
                "missing_file",
                Error,
                format!("{path} is missing from its bound volume. {advice}"),
            )
        }
        Problem::Unresolved(error) => (
            "unresolved_file",
            Error,
            format!("cannot resolve {path}: {error}. Check the volume bindings"),
        ),
        Problem::Unreadable(error) => (
            "unreadable_file",
            Error,
            format!("cannot read {path}: {error}"),
        ),
        Problem::InventoryMismatch => (
            "inventory_mismatch",
            Error,
            format!(
                "{path} differs from its managed inventory. Restore it from the original source"
            ),
        ),
        Problem::Inventory(error) => ("unresolved_inventory", Error, error.to_string()),
        Problem::MissingChecksum => (
            "missing_checksum",
            Warning,
            format!("{path} has no menu checksum for the listed references"),
        ),
        Problem::ChecksumMismatch => (
            "checksum_mismatch",
            Error,
            format!(
                "{path} differs from its menu checksum. Check the file against its source before refreshing checksums"
            ),
        ),
    }
}

struct EntryLabel {
    name: Rc<str>,
    is_default: bool,
}

#[derive(Default)]
struct Labels {
    by_entry: HashMap<(BootTarget, TextRange), EntryLabel>,
    lines: Option<Vec<usize>>,
}

impl Labels {
    fn get(
        &mut self,
        target: BootTarget,
        entry: &verification::Entry,
        source: &str,
        defaults: &[TargetDefault],
    ) -> &EntryLabel {
        self.by_entry
            .entry((target, entry.line))
            .or_insert_with(|| {
                let name = entry
                    .selector
                    .as_ref()
                    .and_then(cli_path)
                    .unwrap_or_else(|| {
                        // An unselectable title can be as large as the expanded menu.
                        let offsets = self.lines.get_or_insert_with(|| {
                            source.match_indices('\n').map(|(i, _)| i).collect()
                        });
                        let line =
                            1 + offsets.partition_point(|&i| i < usize::from(entry.line.start()));
                        format!("Entry at line {line}")
                    });
                EntryLabel {
                    name: name.into(),
                    is_default: defaults
                        .iter()
                        .any(|d| d.target == target && d.selection.line == Some(entry.line)),
                }
            })
    }
}

pub(super) fn verify_files<'a>(
    settings: &Settings,
    bytes: &'a [u8],
    targets: &[BootTarget],
) -> Outcome<(CheckReport<'a>, Option<Verification>)> {
    let mut defaults = Vec::new();
    let (report, result) = verification::verify(settings, bytes, targets, |view| {
        defaults.push(TargetDefault {
            target: view.target(),
            selection: MenuDefault::read(view),
        });
    })?;
    let Some(source) = report.source else {
        return Ok((report, None));
    };
    // Recheck the journal and menu revision after artifact revalidation.
    if read_file(&settings.config, Some(&settings.boot))? != bytes {
        return Err(std::io::Error::other(
            "menu changed during verification. Retry menu check --verify",
        )
        .into());
    }

    let mut labels = Labels::default();
    let mut issues = Vec::new();
    for issue in result.issues {
        let first = &issue.references[0];
        let (code, severity, message) = describe(issue.problem, &first.uri);
        let finding = Finding {
            code,
            severity,
            message,
            span: Some(first.span),
            related: Vec::new(),
        };
        let mut targets = Vec::new();
        let refs = issue
            .references
            .into_iter()
            .map(|r| {
                if targets.last() != Some(&r.target) {
                    targets.push(r.target);
                }
                let (entry, is_default) = r.entry.as_ref().map_or((None, false), |entry| {
                    let label = labels.get(r.target, entry, source, &defaults);
                    (Some(Rc::clone(&label.name)), label.is_default)
                });
                Reference {
                    target: r.target,
                    entry,
                    uri: r.uri,
                    role: role(r.role),
                    is_default,
                    span: r.span,
                }
            })
            .collect();
        issues.push((CheckDiagnostic { finding, targets }, refs));
    }
    Ok((
        report,
        Some(Verification {
            defaults,
            coverage: result.coverage,
            issues,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_menu_cannot_receive_a_previous_revisions_verification() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.boot = dir.path().into();
        settings.config = dir.path().join("limine.conf");
        std::fs::write(dir.path().join("kernel"), "kernel").unwrap();
        std::fs::write(&settings.config, "# replaced\n").unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let result = verify_files(
            &settings,
            b"/Linux\nprotocol: linux\npath: boot():/kernel\n",
            &[target],
        );
        assert!(result.err().unwrap().to_string().contains("menu changed"));
    }
}
