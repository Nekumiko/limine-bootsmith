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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine(String);

impl CommandLine {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSpec {
    kernel: FileUri,
    initrds: Vec<FileUri>,
    command_line: Option<CommandLine>,
}

impl LinuxSpec {
    pub fn new(kernel: FileUri) -> Self {
        Self {
            kernel,
            initrds: Vec::new(),
            command_line: None,
        }
    }

    pub fn with_initrds(mut self, initrds: impl IntoIterator<Item = FileUri>) -> Self {
        self.initrds = initrds.into_iter().collect();
        self
    }

    pub fn with_command_line(mut self, command_line: CommandLine) -> Self {
        self.command_line = Some(command_line);
        self
    }

    pub fn kernel(&self) -> &FileUri {
        &self.kernel
    }
    pub fn initrds(&self) -> &[FileUri] {
        &self.initrds
    }
    pub fn command_line(&self) -> Option<&CommandLine> {
        self.command_line.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfiChainloadSpec {
    image: FileUri,
    command_line: Option<CommandLine>,
    recovery_addon: Option<FileUri>,
}

impl EfiChainloadSpec {
    pub fn new(image: FileUri) -> Self {
        Self {
            image,
            command_line: None,
            recovery_addon: None,
        }
    }

    pub fn with_command_line(mut self, command_line: CommandLine) -> Self {
        self.command_line = Some(command_line);
        self
    }

    pub fn image(&self) -> &FileUri {
        &self.image
    }

    pub fn with_recovery_addon(mut self, addon: FileUri) -> Self {
        self.recovery_addon = Some(addon);
        self
    }

    pub fn recovery_addon(&self) -> Option<&FileUri> {
        self.recovery_addon.as_ref()
    }
    pub fn command_line(&self) -> Option<&CommandLine> {
        self.command_line.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootSpec {
    Linux(LinuxSpec),
    EfiChainload(EfiChainloadSpec),
    EfiBootEntry {
        description: String,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySpec {
    title: String,
    boot: BootSpec,
}

impl EntrySpec {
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

    pub fn title(&self) -> EntryTitle<'_> {
        EntryTitle::new(&self.title).expect("validated title")
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum FieldPatch<T> {
    #[default]
    Keep,
    Set(T),
    Clear,
}

/// The required boot file and, when requested, the protocol that consumes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BootPatch {
    #[default]
    Keep,
    ReplaceFile(FileUri),
    Linux {
        kernel: FileUri,
    },
    EfiChainload {
        image: FileUri,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EntryPatch {
    pub boot: BootPatch,
    pub initrds: FieldPatch<Vec<FileUri>>,
    pub command_line: FieldPatch<CommandLine>,
}
