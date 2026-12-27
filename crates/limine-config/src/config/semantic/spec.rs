use std::fmt;
use std::str::FromStr;

use super::{FileUri, MAX_OPTION_BYTES, ValueError};
use crate::config::EntryTitle;

pub(super) fn validate_literal(value: &str) -> Result<(), ValueError> {
    if value.contains(['\n', '\r', '\0'])
        || value.contains("${")
        || value.trim_matches([' ', '\t']) != value
    {
        return Err(ValueError::InvalidLiteral);
    }
    if value.len() > MAX_OPTION_BYTES {
        return Err(ValueError::TooLong);
    }
    Ok(())
}

pub(super) fn validate_file(file: &FileUri) -> Result<(), ValueError> {
    validate_literal(&file.to_string())
}

/// Literal single-line boot arguments within the option size limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine(String);

impl CommandLine {
    /// Returns the field's spelling without allocating.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for CommandLine {
    type Err = ValueError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        validate_literal(text)?;
        Ok(Self(text.into()))
    }
}

impl fmt::Display for CommandLine {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

/// Linux kernel, ordered initial RAM disks and optional arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSpec {
    kernel: FileUri,
    initrds: Vec<FileUri>,
    command_line: Option<CommandLine>,
}

impl LinuxSpec {
    /// Start with only a kernel and no arguments.
    pub fn new(kernel: FileUri) -> Self {
        Self {
            kernel,
            initrds: Vec::new(),
            command_line: None,
        }
    }

    /// Replace the initial RAM disk list in load order.
    pub fn with_initrds(mut self, initrds: impl IntoIterator<Item = FileUri>) -> Self {
        self.initrds = initrds.into_iter().collect();
        self
    }

    /// Set the boot arguments.
    pub fn with_command_line(mut self, command_line: CommandLine) -> Self {
        self.command_line = Some(command_line);
        self
    }

    /// Kernel file when supplied by the entry.
    pub fn kernel(&self) -> &FileUri {
        &self.kernel
    }
    /// Initial RAM disks in load order.
    pub fn initrds(&self) -> &[FileUri] {
        &self.initrds
    }
    /// Kernel or loader arguments when supplied.
    pub fn command_line(&self) -> Option<&CommandLine> {
        self.command_line.as_ref()
    }
}

/// EFI application and optional arguments or recovery image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfiChainloadSpec {
    image: FileUri,
    command_line: Option<CommandLine>,
    recovery_addon: Option<FileUri>,
}

impl EfiChainloadSpec {
    /// Start with only an EFI image.
    pub fn new(image: FileUri) -> Self {
        Self {
            image,
            command_line: None,
            recovery_addon: None,
        }
    }

    /// Set the boot arguments.
    pub fn with_command_line(mut self, command_line: CommandLine) -> Self {
        self.command_line = Some(command_line);
        self
    }

    /// EFI image to chainload.
    pub fn image(&self) -> &FileUri {
        &self.image
    }

    /// Attach a recovery image to the EFI application.
    pub fn with_recovery_addon(mut self, addon: FileUri) -> Self {
        self.recovery_addon = Some(addon);
        self
    }

    /// Recovery image if configured.
    pub fn recovery_addon(&self) -> Option<&FileUri> {
        self.recovery_addon.as_ref()
    }
    /// Kernel or loader arguments when supplied.
    pub fn command_line(&self) -> Option<&CommandLine> {
        self.command_line.as_ref()
    }
}

/// Protocol and payload of a new entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootSpec {
    /// Boot a Linux kernel with optional initial RAM disks.
    Linux(LinuxSpec),
    /// Start an EFI application from a file.
    EfiChainload(EfiChainloadSpec),
    /// Select a firmware boot option.
    EfiBootEntry {
        /// Firmware boot option description.
        description: String,
        /// Identity used to disambiguate firmware entries.
        fingerprint: super::Blake2bDigest,
    },
}

impl From<LinuxSpec> for BootSpec {
    fn from(spec: LinuxSpec) -> Self {
        Self::Linux(spec)
    }
}

impl From<EfiChainloadSpec> for BootSpec {
    fn from(spec: EfiChainloadSpec) -> Self {
        Self::EfiChainload(spec)
    }
}

/// Checked title and boot configuration for an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySpec {
    title: String,
    boot: BootSpec,
}

impl EntrySpec {
    /// Validate the literal title and boot fields.
    pub fn new(title: EntryTitle<'_>, boot: impl Into<BootSpec>) -> Result<Self, ValueError> {
        validate_title(title)?;
        let boot = boot.into();
        match &boot {
            BootSpec::Linux(spec) => {
                validate_file(spec.kernel())?;
                for file in spec.initrds() {
                    validate_file(file)?;
                }
            }
            BootSpec::EfiChainload(spec) => {
                validate_file(spec.image())?;
                if let Some(addon) = spec.recovery_addon() {
                    validate_file(addon)?;
                }
            }
            BootSpec::EfiBootEntry { description, .. } => {
                if description.is_empty()
                    || description.trim() != description
                    || description.len() > super::MAX_OPTION_BYTES
                {
                    return Err(ValueError::InvalidLiteral);
                }
                validate_literal(description)?;
            }
        }
        Ok(Self {
            title: title.as_str().into(),
            boot,
        })
    }

    /// Validated entry title.
    pub fn title(&self) -> EntryTitle<'_> {
        EntryTitle::new(&self.title).expect("validated title")
    }
    /// Protocol and payload selection.
    pub fn boot(&self) -> &BootSpec {
        &self.boot
    }
}

pub(super) fn validate_title(title: EntryTitle<'_>) -> Result<(), ValueError> {
    if title.as_str().is_empty() || title.as_str().contains("${") {
        return Err(ValueError::InvalidLiteral);
    }
    Ok(())
}

/// Requested change to an optional field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum FieldPatch<T> {
    /// Preserve the current value.
    #[default]
    Keep,
    /// Supply a replacement value.
    Set(T),
    /// Remove the explicit value.
    Clear,
}

/// The required boot file and, when requested, the protocol that consumes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BootPatch {
    /// Preserve the current value.
    #[default]
    Keep,
    /// Replace the main file while retaining the protocol.
    ReplaceFile(FileUri),
    /// Boot a Linux kernel with optional initial RAM disks.
    Linux {
        /// Kernel file when supplied by the entry.
        kernel: FileUri,
    },
    /// Start an EFI application from a file.
    EfiChainload {
        /// EFI image to chainload.
        image: FileUri,
    },
}

/// Changes to boot fields, leaving omitted fields alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EntryPatch {
    /// Protocol and payload selection.
    pub boot: BootPatch,
    /// Initial RAM disks in load order.
    pub initrds: FieldPatch<Vec<FileUri>>,
    /// Kernel or loader arguments when supplied.
    pub command_line: FieldPatch<CommandLine>,
}
