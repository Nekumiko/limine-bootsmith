//! Limine's target-specific interpretation of an authored configuration.
//!
//! Build a [SemanticConfig] with [Document::semantic] for each [BootTarget].
//! An [EntryRef] borrows that view. It can name a different physical line on
//! another target even if the expanded titles match. Use [Origin] to find
//! the authored fields and [ValidationScope] to check shared edits.
//!
//! - [DefaultEntry] describes how the selector resolved. [DefaultPolicy]
//!   controls what happens to it during an edit.
//! - [edit_entry] applies one change. [EditBatch] tracks entries over
//!   several changes and checks the resulting candidate at the end.
//! - [FileOccurrence] retains the source of a file option even when its
//!   digest is malformed. [FileRef] requires the complete URI to parse.
//! - [DigestEdits] binds checksum updates to one source revision.
//!
//! # Changing a global option
//!
//! ```
//! use limine_config::Document;
//! use limine_config::semantic::{FieldPatch, Timeout, ValidationScope, set_timeout};
//!
//! let doc = Document::parse("timeout: 5\n/Linux\nprotocol: linux\npath: boot():/linux\n")?;
//! let target = "UEFI/x86-64/x86-64".parse()?;
//! let scope = ValidationScope::Single(target);
//! let updated = set_timeout(&doc, &scope, FieldPatch::Set(Timeout::Disabled))?;
//! let view = updated.semantic(target)?;
//! assert_eq!(view.timeout()?.unwrap().value, Timeout::Disabled);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod checksum;
mod menu;
mod mutation;
mod options;
mod spec;
mod uri;

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::str::FromStr;
use std::sync::Arc;

use thiserror::Error;

use super::expand::{ExpandedLine, ExpansionTrace};
use super::{
    AstNode, Document, Entry, ExpandedConfig, ExpansionError, MacroContext, OptionLine, TextRange,
    range,
};

pub use checksum::{DetachedFile, DigestEdits, DigestSource, clear_digests, edit_digest};
pub use menu::{DefaultEntry, DefaultEntrySelector, DefaultPolicy, MenuPath, ModuleRef, Timeout};
pub use mutation::{
    EditBatch, EntryAnchor, EntryEdit, EntryPlacement, MenuEditResult, ModuleEdit, edit_entry,
    edit_modules, set_default, set_timeout,
};
pub(super) use options::{IgnoreReason, OptionDisposition};
pub use spec::{
    BootPatch, BootSpec, CommandLine, EfiChainloadSpec, EntryPatch, EntrySpec, FieldPatch,
    LinuxSpec,
};
use uri::ParsedUri;
pub use uri::{
    Blake2bDigest, BootArgument, BootFilePath, ChecksumTarget, Compression, DrivePartition,
    FileUri, FileUriRef, Guid, Resource, ResourceRef, UriError,
};

/// Maximum value prefix in bytes consumed by Limine.
pub const MAX_OPTION_BYTES: usize = 4095;

macro_rules! names {
    ($description:literal, $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        #[doc = $description]
        pub enum $name { $(#[doc = $text] $variant),+ }

        impl $name {
            /// Returns the field's spelling without allocating.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ValueError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                $(if text.eq_ignore_ascii_case($text) { return Ok(Self::$variant); })+
                Err(ValueError::Invalid(stringify!($name)))
            }
        }
    };
}

names!("Firmware interface reported by Limine.", Firmware { Uefi => "UEFI", Bios => "BIOS" });
names!("CPU or loader architecture reported by Limine.", Architecture {
    X86_64 => "x86-64",
    Ia32 => "ia-32",
    Aarch64 => "aarch64",
    Riscv64 => "riscv64",
    LoongArch64 => "loongarch64",
});

/// Firmware, running CPU and loader architecture used to evaluate a menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootTarget {
    firmware: Firmware,
    cpu: Architecture,
    loader: Architecture,
}

impl BootTarget {
    /// Combine the three target components. Check compatibility with `is_supported`.
    pub const fn new(firmware: Firmware, cpu: Architecture, loader: Architecture) -> Self {
        Self {
            firmware,
            cpu,
            loader,
        }
    }
    /// Firmware interface used to boot.
    pub const fn firmware(self) -> Firmware {
        self.firmware
    }
    /// Architecture reported by the running CPU.
    pub const fn cpu(self) -> Architecture {
        self.cpu
    }
    /// Architecture of the Limine executable.
    pub const fn loader(self) -> Architecture {
        self.loader
    }

    /// Whether this CPU can run a loader built by the pinned Limine ports.
    pub const fn is_supported(self) -> bool {
        // The IA-32 ports run on both CPU types reported by current_arch().
        use Architecture::*;
        matches!(
            (self.firmware, self.cpu, self.loader),
            (Firmware::Bios | Firmware::Uefi, Ia32 | X86_64, Ia32)
                | (Firmware::Uefi, X86_64, X86_64)
                | (Firmware::Uefi, Aarch64, Aarch64)
                | (Firmware::Uefi, Riscv64, Riscv64)
                | (Firmware::Uefi, LoongArch64, LoongArch64)
        )
    }

    /// Substitution values for this target's built-in macros.
    pub fn macro_context(self) -> MacroContext<'static> {
        MacroContext::new(
            self.cpu.as_str(),
            self.firmware.as_str(),
            self.loader.as_str(),
        )
    }
}

impl fmt::Display for BootTarget {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}/{}/{}", self.firmware, self.cpu, self.loader)
    }
}

impl FromStr for BootTarget {
    type Err = ValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (firmware, rest) = value
            .split_once('/')
            .ok_or(ValueError::Invalid("boot target"))?;
        let (cpu, loader) = rest
            .split_once('/')
            .ok_or(ValueError::Invalid("boot target"))?;
        Ok(Self::new(firmware.parse()?, cpu.parse()?, loader.parse()?))
    }
}

/// Sorted set of at least two distinct environments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedTargets(Vec<BootTarget>);

/// Environments in which a proposed source change must be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationScope {
    /// Evaluate one boot environment.
    Single(BootTarget),
    /// Evaluate every member of a shared target set.
    Shared(SharedTargets),
}

impl ValidationScope {
    /// Sort and deduplicate targets, rejecting fewer than two distinct values.
    pub fn shared(targets: impl IntoIterator<Item = BootTarget>) -> Result<Self, ValueError> {
        let mut targets: Vec<_> = targets.into_iter().collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.len() < 2 {
            return Err(ValueError::Invalid(
                "shared scope requires at least two distinct targets",
            ));
        }
        Ok(Self::Shared(SharedTargets(targets)))
    }

    /// Boot environments covered by this result.
    pub fn targets(&self) -> &[BootTarget] {
        match self {
            Self::Single(target) => std::slice::from_ref(target),
            Self::Shared(SharedTargets(targets)) => targets,
        }
    }

    pub(crate) fn require_target(&self, target: BootTarget) -> Result<(), SemanticEditError> {
        if self.targets().contains(&target) {
            Ok(())
        } else {
            Err(SemanticEditError::OutOfScope(target))
        }
    }

    pub(crate) fn views(
        &self,
        document: &Document,
    ) -> Result<Vec<SemanticConfig>, SemanticEditError> {
        let mut views = Vec::new();
        for &target in self.targets() {
            views.push(
                document
                    .semantic(target)
                    .map_err(|error| SemanticEditError::Expansion { target, error })?,
            );
        }
        Ok(views)
    }
}

/// A value violates a Limine field constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ValueError {
    /// The named field has an invalid value.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Text cannot be represented as a literal Limine field.
    #[error("text cannot be represented as a literal Limine field")]
    InvalidLiteral,
    /// Option exceeds Limine's 4095-byte value limit.
    #[error("option exceeds Limine's 4095-byte value limit")]
    TooLong,
}

/// Links effective values to a physical authored line and its contributing macro uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Range of the original physical line.
    pub line: TextRange,
    /// Exact authored byte range when the effective text is one literal piece.
    pub literal: Option<TextRange>,
    /// Byte range in the expanded text, which may end inside a UTF-8 character.
    pub expanded: TextRange,
    /// Substitutions contributing to the expanded value.
    pub macros: Vec<MacroOrigin>,
}

/// Locations linking a macro use to its definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroOrigin {
    /// Range of the reference in the authored text.
    pub use_site: TextRange,
    /// Definition range when a source definition supplies the value.
    pub definition: Option<TextRange>,
}

/// Interpreted value paired with its source mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved<T> {
    /// Effective value after interpretation.
    pub value: T,
    /// Authored location and macro substitutions that produced this value.
    pub origin: Origin,
}

/// An effective field could not be interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind} on authored line {origin:?}")]
pub struct SemanticError {
    /// Category of the reported problem.
    pub kind: SemanticErrorKind,
    /// Authored location and macro substitutions that produced this value.
    pub origin: Origin,
}

/// Reason an expanded field could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SemanticErrorKind {
    /// The 4095-byte option prefix splits a UTF-8 character.
    #[error("the 4095-byte option prefix splits a UTF-8 character")]
    SplitUtf8,
    /// Invalid Limine file locator.
    #[error(transparent)]
    Uri(#[from] UriError),
    /// Invalid field contents.
    #[error(transparent)]
    Value(#[from] ValueError),
    /// Source mapping is ambiguous.
    #[error("source mapping is ambiguous")]
    AmbiguousSource,
}

/// A requested change failed source or target validation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SemanticEditError {
    /// The request belongs to a different authored revision.
    #[error("the request belongs to a different authored revision")]
    StaleRevision,
    /// The selected occurrence belongs to a target outside the edit scope.
    #[error("the request's boot target {0} is outside the validation scope")]
    OutOfScope(BootTarget),
    /// Expansion failed while evaluating a boot environment.
    #[error("could not expand configuration for {target}: {error}")]
    Expansion {
        /// Boot environment used for interpretation.
        target: BootTarget,
        /// Underlying failure.
        #[source]
        error: ExpansionError,
    },
    /// The requested result cannot be established across the listed targets.
    #[error("{reason} ({})", .targets.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))]
    Conflict {
        /// Boot environments covered by this result.
        targets: Vec<BootTarget>,
        /// Explanation of the conflicting requirements.
        reason: &'static str,
    },
    #[error(
        "the selected default {0} would be removed. Choose --select-default ENTRY or --clear-default"
    )]
    /// The edit would remove the selected default without a replacement policy.
    RemovedDefault(String),
    /// Failed to resolve a field required by the edit.
    #[error("{0}")]
    Field(#[from] SemanticError),
    /// Invalid field contents.
    #[error(transparent)]
    Value(#[from] ValueError),
    /// Invalid Limine file locator.
    #[error(transparent)]
    Uri(#[from] UriError),
    /// The underlying syntax edit failed.
    #[error(transparent)]
    Edit(#[from] super::EditError),
    /// The text exceeds the 32-bit syntax tree size limit.
    #[error(transparent)]
    InputTooLarge(#[from] super::InputTooLarge),
}

/// Construct a conflict for the affected boot environments.
pub fn conflict(
    targets: impl IntoIterator<Item = BootTarget>,
    reason: &'static str,
) -> SemanticEditError {
    SemanticEditError::Conflict {
        targets: targets.into_iter().collect(),
        reason,
    }
}

pub(crate) fn check_revision(document: &Document, revision: u64) -> Result<(), SemanticEditError> {
    if document.revision == revision {
        Ok(())
    } else {
        Err(SemanticEditError::StaleRevision)
    }
}

/// Boot protocol or structural role of an effective entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind<'a> {
    /// Container for nested menu entries.
    Directory,
    /// Boot a Linux kernel with optional initial RAM disks.
    Linux,
    /// Start an EFI application from a file.
    EfiChainload,
    /// Load a kernel using the Limine protocol.
    Limine,
    /// Load a Multiboot 1 kernel.
    Multiboot1,
    /// Load a Multiboot 2 kernel.
    Multiboot2,
    /// Transfer control to another BIOS boot sector.
    BiosChainload,
    /// Select a firmware boot option.
    EfiBootEntry,
    /// Protocol name unknown to this interpreter.
    Unsupported(&'a str),
    /// No protocol was supplied.
    Unspecified,
    /// The protocol field could not be interpreted.
    InvalidProtocol,
}

impl EntryKind<'_> {
    pub(crate) fn kernel(self) -> bool {
        matches!(
            self,
            Self::Linux | Self::Limine | Self::Multiboot1 | Self::Multiboot2
        )
    }
}

/// How Limine uses a referenced file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileRole {
    /// Executable kernel payload.
    Kernel,
    /// Initial RAM disk loaded with Linux.
    Initrd,
    /// Additional payload loaded by the kernel protocol.
    Module,
    /// EFI application to chainload.
    EfiImage,
    /// Supplementary image for recovery.
    RecoveryAddon,
    /// Hardware description blob.
    DeviceTree,
    /// Menu background image.
    Wallpaper,
    /// Terminal glyph data.
    Font,
}

/// Disposition of one option after precedence and protocol checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OptionStatus {
    /// This occurrence contributes to the result.
    Effective,
    /// Another occurrence takes precedence.
    Shadowed,
    /// This option does not apply in the current context.
    Ignored,
    /// The library does not assign semantics to this option.
    Uninterpreted,
}

#[derive(Debug)]
struct EntryRecord {
    title: TextRange,
    line: usize,
    options: Range<usize>,
    parent: Option<usize>,
    end: usize,
    expanded: bool,
}

#[derive(Debug)]
struct OptionRecord {
    key: TextRange,
    value: TextRange,
    effective: TextRange,
    line: usize,
    file: Option<FileRecord>,
    disposition: options::StoredDisposition,
}

#[derive(Debug, Clone)]
pub(super) struct FileRecord {
    effective: TextRange,
    role: FileRole,
    parsed: Result<ParsedUri, SemanticErrorKind>,
}

/// The snapshot owns expanded text and an index of byte ranges. Borrowing an entry
/// or file only borrows the snapshot and does not retain the CST.
#[derive(Debug)]
pub struct SemanticConfig {
    target: BootTarget,
    revision: u64,
    text: Arc<String>,
    lines: Vec<ExpandedLine>,
    diagnostics: Vec<SemanticErrorRecord>,
    entries: Vec<EntryRecord>,
    entries_by_line: HashMap<usize, usize>,
    options: Vec<OptionRecord>,
    globals: Range<usize>,
}

/// A parse diagnostic after expansion, mapped back to source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticErrorRecord {
    /// Reported problem in the expanded view.
    pub diagnostic: super::Diagnostic,
    /// Authored location and macro substitutions that produced this value.
    pub origin: Origin,
}

impl Document {
    /// Expand for one target and index its entries and options.
    pub fn semantic(&self, target: BootTarget) -> Result<SemanticConfig, ExpansionError> {
        self.semantic_with_limit(target, MacroContext::DEFAULT_MAX_OUTPUT_BYTES)
    }

    /// Build a target view with an explicit expanded byte budget.
    pub fn semantic_with_limit(
        &self,
        target: BootTarget,
        limit: usize,
    ) -> Result<SemanticConfig, ExpansionError> {
        let expanded = self.expand(&target.macro_context().with_max_output_bytes(limit))?;
        Ok(SemanticConfig::from_expanded(
            expanded,
            target,
            self.revision,
        ))
    }
}

impl SemanticConfig {
    pub(super) fn from_expanded(
        mut expanded: ExpandedConfig,
        target: BootTarget,
        revision: u64,
    ) -> Self {
        let ExpansionTrace { text, lines } = std::mem::replace(
            &mut expanded.trace,
            ExpansionTrace {
                text: String::new(),
                lines: Vec::new(),
            },
        );
        let mut view = SemanticConfig {
            target,
            revision,
            text: Arc::new(text),
            lines,
            diagnostics: Vec::new(),
            entries: Vec::new(),
            entries_by_line: HashMap::new(),
            options: Vec::new(),
            globals: 0..0,
        };
        view.diagnostics = expanded
            .diagnostics()
            .iter()
            .map(|&diagnostic| SemanticErrorRecord {
                diagnostic,
                origin: view.origin(
                    view.line_at(diagnostic.range.start().into()),
                    diagnostic.range,
                ),
            })
            .collect();
        view.globals = view.index_options(expanded.config().options());
        for entry in expanded.config().entries() {
            view.index_entry(entry, None);
        }
        view.index_files();
        view.index_option_dispositions();
        view
    }
    /// Boot environment used for interpretation.
    pub fn target(&self) -> BootTarget {
        self.target
    }
    /// Substituted source used for this view's byte offsets.
    pub fn expanded_text(&self) -> &str {
        &self.text
    }
    /// Expanded parse failures mapped to authored locations.
    pub fn diagnostics(&self) -> &[SemanticErrorRecord] {
        &self.diagnostics
    }

    /// Every entry in source order, including descendants.
    pub fn entries(&self) -> impl Iterator<Item = EntryRef<'_>> {
        (0..self.entries.len()).map(|index| EntryRef { view: self, index })
    }

    /// Top-level entries in menu order.
    pub fn roots(&self) -> impl Iterator<Item = EntryRef<'_>> {
        self.children(None)
    }

    fn children(&self, parent: Option<usize>) -> impl Iterator<Item = EntryRef<'_>> {
        let mut index = parent.map_or(0, |index| index + 1);
        let end = parent.map_or(self.entries.len(), |index| self.entries[index].end);
        std::iter::from_fn(move || {
            if index == end {
                return None;
            }
            let entry = EntryRef { view: self, index };
            index = entry.record().end;
            Some(entry)
        })
    }

    /// Options outside entry bodies.
    pub fn globals(&self) -> impl Iterator<Item = OptionOccurrence<'_>> + Clone {
        self.options_in(self.globals.clone(), None)
    }

    /// File occurrences in global options.
    pub fn global_files(&self) -> impl Iterator<Item = FileOccurrence<'_>> {
        self.globals().filter_map(OptionOccurrence::file)
    }

    /// Global and entry file occurrences before strict URI parsing.
    pub fn files(&self) -> impl Iterator<Item = FileOccurrence<'_>> {
        self.global_files()
            .chain(self.entries().flat_map(EntryRef::file_occurrences))
    }

    pub(crate) fn entry_at_line(&self, line: usize) -> Option<EntryRef<'_>> {
        self.entries_by_line
            .get(&line)
            .map(|&index| EntryRef { view: self, index })
    }

    fn index_entry(&mut self, entry: Entry, parent: Option<usize>) {
        let header = entry.header();
        let index = self.entries.len();
        let options = self.index_options(entry.options());
        let line = self.line_at(header.syntax().text_range().start().into());
        self.entries_by_line
            .insert(self.lines[line].source.start().into(), index);
        self.entries.push(EntryRecord {
            title: header.title().syntax().text_range(),
            line,
            options,
            parent,
            end: index + 1,
            expanded: header.is_expanded(),
        });
        for child in entry.entries() {
            self.index_entry(child, Some(index));
        }
        self.entries[index].end = self.entries.len();
    }

    fn index_options(&mut self, options: impl Iterator<Item = OptionLine>) -> Range<usize> {
        let start = self.options.len();
        for option in options {
            let value = option.value().syntax().text_range();
            let start = usize::from(value.start());
            self.options.push(OptionRecord {
                key: option.key().syntax().text_range(),
                value,
                effective: range(
                    start,
                    start + usize::from(value.len()).min(MAX_OPTION_BYTES),
                ),
                line: self.line_at(option.syntax().text_range().start().into()),
                file: None,
                disposition: options::StoredDisposition::Uninterpreted,
            });
        }
        start..self.options.len()
    }

    fn index_files(&mut self) {
        let mut files = Vec::new();
        files.extend(
            self.all_named(self.globals.clone(), "wallpaper")
                .map(|index| (index, FileRole::Wallpaper)),
        );
        for (key, role) in [
            ("term_font", FileRole::Font),
            ("global_dtb", FileRole::DeviceTree),
        ] {
            if let Some(index) = self.first(self.globals.clone(), &[key]) {
                files.push((index, role));
            }
        }
        for entry in self.entries() {
            let kind = entry.kind();
            if kind.kernel() {
                files.extend(
                    entry
                        .lookup(&["path", "kernel_path"])
                        .map(|option| (option.index, FileRole::Kernel)),
                );
                let role = if kind == EntryKind::Linux {
                    FileRole::Initrd
                } else {
                    FileRole::Module
                };
                files.extend(
                    self.all_named(entry.record().options.clone(), "module_path")
                        .map(|index| (index, role)),
                );
            } else if kind == EntryKind::EfiChainload {
                files.extend(
                    entry
                        .lookup(&["path", "image_path"])
                        .map(|option| (option.index, FileRole::EfiImage)),
                );
                files.extend(
                    entry
                        .lookup(&["bootsmith_recovery_addon"])
                        .map(|option| (option.index, FileRole::RecoveryAddon)),
                );
            }
            if entry.can_use_device_tree() {
                files.extend(
                    entry
                        .lookup(&["dtb_path"])
                        .map(|option| (option.index, FileRole::DeviceTree)),
                );
            }
        }
        for (index, role) in files {
            let effective = self.options[index].effective;
            let parsed = self
                .prefix(index)
                .map_err(|error| error.kind)
                .and_then(|text| ParsedUri::parse(text).map_err(Into::into));
            self.options[index].file = Some(FileRecord {
                effective,
                role,
                parsed,
            });
        }
    }

    fn slice(&self, span: TextRange) -> &str {
        &self.text[indices(span)]
    }

    fn prefix(&self, index: usize) -> Result<&str, SemanticError> {
        let option = &self.options[index];
        std::str::from_utf8(&self.text.as_bytes()[indices(option.effective)]).map_err(|_| {
            SemanticError {
                kind: SemanticErrorKind::SplitUtf8,
                origin: self.origin(option.line, option.effective),
            }
        })
    }

    fn line_at(&self, offset: usize) -> usize {
        self.lines
            .partition_point(|line| usize::from(line.output.start()) <= offset)
            .saturating_sub(1)
    }

    fn origin(&self, line: usize, expanded: TextRange) -> Origin {
        self.lines[line].origin(expanded)
    }

    fn options_in(
        &self,
        span: Range<usize>,
        entry: Option<usize>,
    ) -> impl Iterator<Item = OptionOccurrence<'_>> + Clone {
        span.map(move |index| OptionOccurrence {
            view: self,
            index,
            entry,
        })
    }

    fn first(&self, span: Range<usize>, aliases: &[&str]) -> Option<usize> {
        aliases
            .iter()
            .find_map(|name| self.all_named(span.clone(), name).next())
    }

    fn all_named<'a>(
        &'a self,
        span: Range<usize>,
        name: &'a str,
    ) -> impl Iterator<Item = usize> + 'a {
        span.filter(move |&index| {
            self.slice(self.options[index].key)
                .eq_ignore_ascii_case(name)
        })
    }

    pub(super) fn global(&self, names: &[&str]) -> Option<OptionOccurrence<'_>> {
        self.first(self.globals.clone(), names)
            .map(|index| OptionOccurrence {
                view: self,
                index,
                entry: None,
            })
    }
}

/// Borrowed entry in one target's expanded menu.
#[derive(Debug, Clone, Copy)]
pub struct EntryRef<'a> {
    view: &'a SemanticConfig,
    index: usize,
}

impl<'a> EntryRef<'a> {
    fn record(self) -> &'a EntryRecord {
        &self.view.entries[self.index]
    }
    /// Expanded menu title.
    pub fn title(self) -> &'a str {
        self.view.slice(self.record().title)
    }
    /// Authored location and macro substitutions that produced this value.
    pub fn origin(self) -> Origin {
        self.view.origin(self.record().line, self.record().title)
    }
    /// Boot environment used for interpretation.
    pub fn target(self) -> BootTarget {
        self.view.target
    }
    /// Whether the directory carries the expanded marker.
    pub fn expanded(self) -> bool {
        self.record().expanded
    }
    /// Enclosing entry, or none at the top level.
    pub fn parent(self) -> Option<Self> {
        self.record().parent.map(|index| Self {
            view: self.view,
            index,
        })
    }
    /// Immediate child entries in menu order.
    pub fn children(self) -> impl Iterator<Item = Self> {
        self.view.children(Some(self.index))
    }
    /// Whether this entry has child entries.
    pub fn is_directory(self) -> bool {
        self.record().end != self.index + 1
    }

    pub(crate) fn source_line(self) -> usize {
        self.view.lines[self.record().line].source.start().into()
    }
    pub(crate) fn revision(self) -> u64 {
        self.view.revision
    }

    /// `#@` annotations in this entry's own body, including their source spans.
    pub fn annotations(self) -> impl Iterator<Item = Resolved<&'a str>> {
        let start = self.record().line + 1;
        let end = self
            .view
            .entries
            .get(self.index + 1)
            .map_or(self.view.lines.len(), |next| next.line);
        self.view.lines[start..end].iter().filter_map(move |line| {
            let value = self.view.slice(line.output).strip_prefix("#@")?;
            Some(Resolved {
                value,
                origin: line.origin(line.output),
            })
        })
    }

    /// All option occurrences directly in this entry.
    pub fn options(self) -> impl Iterator<Item = OptionOccurrence<'a>> + Clone {
        self.view
            .options_in(self.record().options.clone(), Some(self.index))
    }

    pub(super) fn lookup(self, aliases: &[&str]) -> Option<OptionOccurrence<'a>> {
        self.view
            .first(self.record().options.clone(), aliases)
            .map(|index| OptionOccurrence {
                view: self.view,
                index,
                entry: Some(self.index),
            })
    }

    /// Effective protocol name and its source when present.
    pub fn protocol(self) -> Result<Option<Resolved<&'a str>>, SemanticError> {
        resolve_text(self.lookup(&["protocol"]))
    }
    /// Kernel or loader arguments when supplied.
    pub fn command_line(self) -> Result<Option<Resolved<&'a str>>, SemanticError> {
        resolve_text(self.lookup(&["kernel_cmdline", "cmdline"]))
    }

    /// Classify this entry by structure and protocol.
    pub fn kind(self) -> EntryKind<'a> {
        if self.is_directory() {
            return EntryKind::Directory;
        }
        let Some(protocol) = self.lookup(&["protocol"]) else {
            return EntryKind::Unspecified;
        };
        match protocol.text() {
            Ok("linux") => EntryKind::Linux,
            Ok("efi" | "uefi" | "efi_chainload") => EntryKind::EfiChainload,
            Ok("limine") => EntryKind::Limine,
            Ok("multiboot1" | "multiboot") => EntryKind::Multiboot1,
            Ok("multiboot2") => EntryKind::Multiboot2,
            Ok("bios" | "bios_chainload") => EntryKind::BiosChainload,
            Ok("efi_boot_entry") => EntryKind::EfiBootEntry,
            Ok(other) => EntryKind::Unsupported(other),
            Err(_) => EntryKind::InvalidProtocol,
        }
    }

    /// Evaluate whether this entry applies in its boot environment.
    pub fn visible(self) -> Result<bool, SemanticError> {
        let kind = self.kind();
        match (kind, self.target().firmware()) {
            (EntryKind::Directory, _) => return Ok(true),
            (EntryKind::BiosChainload, Firmware::Uefi)
            | (EntryKind::EfiChainload | EntryKind::EfiBootEntry, Firmware::Bios) => {
                return Ok(false);
            }
            _ => {}
        }
        if !self.matches_target_conditions()? {
            return Ok(false);
        }
        if kind == EntryKind::InvalidProtocol {
            self.protocol()?;
        }
        Ok(true)
    }

    /// Evaluate the entry's target conditions independently of its protocol.
    pub fn matches_target_conditions(self) -> Result<bool, SemanticError> {
        for (key, expected, list) in [
            ("if_fw_type", self.target().firmware.as_str(), false),
            ("if_arch", self.target().cpu.as_str(), true),
            ("if_loader_arch", self.target().loader.as_str(), true),
        ] {
            if let Some(option) = self.lookup(&[key]) {
                let text = option.text()?;
                let matches = if list {
                    architecture_tokens(text).any(|value| value.eq_ignore_ascii_case(expected))
                } else {
                    text.eq_ignore_ascii_case(expected)
                };
                if !matches {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// File options before validating their URI and digest.
    pub fn file_occurrences(self) -> impl Iterator<Item = FileOccurrence<'a>> {
        self.options().filter_map(OptionOccurrence::file)
    }

    /// Parse each file used by this entry, reporting errors individually.
    pub fn files(self) -> impl Iterator<Item = Result<FileRef<'a>, SemanticError>> {
        self.file_occurrences().map(FileOccurrence::strict)
    }

    fn singleton(self, role: FileRole) -> Result<Option<Resolved<FileRef<'a>>>, SemanticError> {
        self.file_occurrences()
            .find(|file| file.role() == role)
            .map(|file| {
                Ok(Resolved {
                    value: file.strict()?,
                    origin: file.origin(),
                })
            })
            .transpose()
    }

    /// Kernel file when supplied by the entry.
    pub fn kernel(self) -> Result<Option<Resolved<FileRef<'a>>>, SemanticError> {
        self.singleton(FileRole::Kernel)
    }
    /// EFI image to chainload.
    pub fn image(self) -> Result<Option<Resolved<FileRef<'a>>>, SemanticError> {
        self.singleton(FileRole::EfiImage)
    }
    /// Effective device tree file if present.
    pub fn device_tree(self) -> Result<Option<Resolved<FileRef<'a>>>, SemanticError> {
        let local = self.singleton(FileRole::DeviceTree)?;
        if local.is_some() || !self.can_use_device_tree() {
            return Ok(local);
        }
        self.view
            .global_files()
            .find(|file| file.role() == FileRole::DeviceTree)
            .map(|file| {
                Ok(Resolved {
                    value: file.strict()?,
                    origin: file.origin(),
                })
            })
            .transpose()
    }

    pub(super) fn can_use_device_tree(self) -> bool {
        let loader = self.target().loader();
        match self.kind() {
            EntryKind::Directory => false,
            EntryKind::Limine => true,
            EntryKind::Linux => !matches!(loader, Architecture::X86_64 | Architecture::Ia32),
            _ => loader == Architecture::Riscv64,
        }
    }

    /// Initial RAM disks in load order.
    pub fn initrds(self) -> impl Iterator<Item = Result<FileRef<'a>, SemanticError>> {
        self.file_occurrences()
            .filter(|file| file.role() == FileRole::Initrd)
            .map(FileOccurrence::strict)
    }
}

/// Mirrors the ASCII prefix consumed by Limine's strtoui, including saturation
/// on overflow. A leading sign, whitespace, or 0x prefix is never skipped.
pub(super) fn read_unsigned(bytes: &[u8], radix: u32) -> (u64, bool) {
    let mut value = 0_u64;
    let mut consumed = 0;
    for digit in bytes.iter().map(|&byte| char::from(byte).to_digit(radix)) {
        let Some(digit) = digit else { break };
        value = value
            .saturating_mul(radix.into())
            .saturating_add(digit.into());
        consumed += 1;
    }
    (value, consumed == bytes.len() && consumed != 0)
}

pub(super) fn architecture_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_ascii_whitespace() || c == '\u{b}')
        .filter(|token| !token.is_empty())
}

fn resolve_text(
    option: Option<OptionOccurrence<'_>>,
) -> Result<Option<Resolved<&str>>, SemanticError> {
    option
        .map(|option| {
            Ok(Resolved {
                value: option.text()?,
                origin: option.origin(),
            })
        })
        .transpose()
}

/// One option in an expanded configuration, including shadowed options.
#[derive(Debug, Clone, Copy)]
pub struct OptionOccurrence<'a> {
    view: &'a SemanticConfig,
    index: usize,
    entry: Option<usize>,
}

impl<'a> OptionOccurrence<'a> {
    fn record(self) -> &'a OptionRecord {
        &self.view.options[self.index]
    }
    /// Expanded option name.
    pub fn key(self) -> &'a str {
        self.view.slice(self.record().key)
    }

    /// Source mapping for the option name.
    pub fn key_origin(self) -> Origin {
        self.view.origin(self.record().line, self.record().key)
    }

    pub(super) fn has_authored_delimiter(self) -> bool {
        let record = self.record();
        // The delimiter immediately follows the key in the expanded syntax.
        self.view.lines[record.line]
            .pieces
            .iter()
            .any(|piece| piece.literal && piece.output.contains(record.key.end()))
    }
    pub(super) fn effective_bytes(self) -> &'a [u8] {
        &self.view.text.as_bytes()[indices(self.record().effective)]
    }
    /// Full substituted value before Limine's option length limit.
    pub fn expanded_value(self) -> &'a str {
        self.view.slice(self.record().value)
    }
    /// Read the limited value or report a split UTF-8 character.
    pub fn text(self) -> Result<&'a str, SemanticError> {
        self.view.prefix(self.index)
    }
    /// Authored location and macro substitutions that produced this value.
    pub fn origin(self) -> Origin {
        self.view
            .origin(self.record().line, self.record().effective)
    }
    pub(super) fn value_origin(self, relative: Range<usize>) -> Origin {
        let start = usize::from(self.record().effective.start());
        self.view.origin(
            self.record().line,
            range(start + relative.start, start + relative.end),
        )
    }
    /// Entry containing this option, or none for a global option.
    pub fn entry(self) -> Option<EntryRef<'a>> {
        self.entry.map(|index| EntryRef {
            view: self.view,
            index,
        })
    }
    pub(crate) fn source_line(self) -> usize {
        self.view.lines[self.record().line].source.start().into()
    }

    /// File interpretation when this occurrence has a file role.
    pub fn file(self) -> Option<FileOccurrence<'a>> {
        self.record().file.as_ref().map(|_| FileOccurrence(self))
    }
}

/// A file-valued option whose URI may still be malformed.
#[derive(Debug, Clone, Copy)]
pub struct FileOccurrence<'a>(OptionOccurrence<'a>);

impl<'a> FileOccurrence<'a> {
    fn record(self) -> &'a FileRecord {
        self.0.record().file.as_ref().expect("file occurrence")
    }
    /// Purpose of the file in the menu.
    pub fn role(self) -> FileRole {
        self.record().role
    }
    /// Authored location and macro substitutions that produced this value.
    pub fn origin(self) -> Origin {
        self.0.origin()
    }
    /// Underlying option including its source mapping.
    pub fn option(self) -> OptionOccurrence<'a> {
        self.0
    }
    /// Boot environment used for interpretation.
    pub fn target(self) -> BootTarget {
        self.0.view.target
    }
    /// Whether the occurrence was obtained from this document revision.
    pub fn revision_matches(self, document: &Document) -> bool {
        self.0.view.revision == document.revision
    }

    fn parsed(self) -> Result<&'a ParsedUri, SemanticError> {
        self.record().parsed.as_ref().map_err(|kind| SemanticError {
            kind: kind.clone(),
            origin: self.origin(),
        })
    }

    /// Resource, path and compression without the digest suffix.
    pub fn checksum_target(self) -> Result<ChecksumTarget<'a>, SemanticError> {
        Ok(self.parsed()?.locator(self.0.text()?))
    }

    /// Distinguish an absent suffix from a valid or malformed digest.
    pub fn authored_digest(self) -> Result<AuthoredDigest<'a>, SemanticError> {
        let parsed = self.parsed()?;
        Ok(match &parsed.suffix {
            None => AuthoredDigest::Missing,
            Some((_, Ok(digest))) => AuthoredDigest::Valid(*digest),
            Some((suffix, Err(error))) => {
                let start = usize::from(self.record().effective.start());
                let expanded = range(start + suffix.start, start + suffix.end);
                AuthoredDigest::Malformed {
                    suffix: self.0.view.slice(expanded),
                    error: SemanticError {
                        kind: (*error).into(),
                        origin: self.0.view.origin(self.0.record().line, expanded),
                    },
                }
            }
        })
    }

    /// Require a valid locator and any supplied digest to parse.
    pub fn strict(self) -> Result<FileRef<'a>, SemanticError> {
        if let AuthoredDigest::Malformed { error, .. } = self.authored_digest()? {
            return Err(error);
        }
        let uri = self
            .parsed()?
            .strict(self.0.text()?)
            .expect("validated digest");
        Ok(FileRef {
            occurrence: self,
            uri,
        })
    }
}

/// State of a digest suffix before repair.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthoredDigest<'a> {
    /// No checksum suffix was supplied.
    Missing,
    /// A parsed BLAKE2b digest.
    Valid(Blake2bDigest),
    /// A suffix is present but cannot be used as a digest.
    Malformed {
        /// Original invalid suffix.
        suffix: &'a str,
        /// Underlying failure.
        error: SemanticError,
    },
}

/// Validated URI and the occurrence that supplied it.
#[derive(Debug, Clone, Copy)]
pub struct FileRef<'a> {
    occurrence: FileOccurrence<'a>,
    uri: FileUriRef<'a>,
}

impl<'a> FileRef<'a> {
    /// Borrow the parsed locator.
    pub fn uri(&self) -> FileUriRef<'_> {
        self.uri
    }
    /// Return the option from which this file was parsed.
    pub fn occurrence(self) -> FileOccurrence<'a> {
        self.occurrence
    }
    /// Purpose of the file in the menu.
    pub fn role(self) -> FileRole {
        self.occurrence.role()
    }
    /// Authored location and macro substitutions that produced this value.
    pub fn origin(self) -> Origin {
        self.occurrence.origin()
    }
}

pub(crate) fn indices(span: TextRange) -> Range<usize> {
    span.start().into()..span.end().into()
}

impl ExpandedLine {
    pub(super) fn origin(&self, expanded: TextRange) -> Origin {
        let literal = self
            .pieces
            .iter()
            .find(|piece| piece.literal && piece.output.contains_range(expanded))
            .map(|piece| expanded - piece.output.start() + piece.source.start());
        let macros = self
            .pieces
            .iter()
            .filter(|piece| {
                !piece.literal
                    && (piece
                        .output
                        .intersect(expanded)
                        .is_some_and(|span| !span.is_empty())
                        || expanded.contains_inclusive(piece.output.start()))
            })
            .map(|piece| MacroOrigin {
                use_site: piece.source,
                definition: piece.definition,
            })
            .collect();
        Origin {
            line: self.source,
            literal,
            expanded,
            macros,
        }
    }
}
