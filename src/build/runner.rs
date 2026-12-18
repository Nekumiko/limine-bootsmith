//! Shared generator contracts.

use std::{
    io,
    path::{Path, PathBuf},
};

use crate::{
    config::semantic::{Architecture, CommandLine},
    managed::BootVariant,
};

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum EmbeddedCommandLine {
    #[default]
    Disabled,
    System,
    File(PathBuf),
    Text(CommandLine),
}

impl EmbeddedCommandLine {
    pub fn resolve(&self) -> io::Result<Option<CommandLine>> {
        let path = match self {
            Self::Disabled => return Ok(None),
            Self::Text(line) => return Ok(Some(line.clone())),
            Self::System => Path::new("/etc/kernel/cmdline"),
            Self::File(path) => path,
        };
        std::fs::read_to_string(path)?
            .trim_end_matches(['\r', '\n'])
            .parse()
            .map(Some)
            .map_err(io::Error::other)
    }
}

#[derive(Debug, Clone, Default)]
pub struct UkiOptions {
    pub command_line: EmbeddedCommandLine,
    pub os_release: Option<PathBuf>,
    pub splash: Option<PathBuf>,
    pub stub: Option<PathBuf>,
    pub ukify_config: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum KernelOutput {
    #[default]
    Linux,
    Uki(UkiOptions),
}

/// All outputs from a kernel are prepared inside one staging directory.
/// The runner returns success only after the requested variant is complete.
pub trait BuildRunner {
    fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()>;

    fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
        None
    }

    fn generator(&self) -> Option<&'static str> {
        None
    }

    fn early_microcode(&self, _: &BuildRequest<'_>) -> io::Result<Option<PathBuf>> {
        Ok(None)
    }
}

/// Adapter inputs after resolving the build's command-line source.
#[non_exhaustive]
pub enum BuildOutput<'a> {
    Linux,
    Uki {
        os_release: Option<&'a Path>,
        splash: Option<&'a Path>,
        stub: Option<&'a Path>,
        ukify_config: Option<&'a Path>,
    },
}

pub struct BuildRequest<'a> {
    pub version: &'a str,
    pub variant: BootVariant,
    pub output: BuildOutput<'a>,
    pub kernel_image: &'a Path,
    pub early_initrds: &'a [PathBuf],
    pub cpu: Option<Architecture>,
    pub command_line: Option<CommandLine>,
    pub workspace: &'a Path,
    pub destination: &'a Path,
}
