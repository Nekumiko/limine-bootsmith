//! Build inputs and subprocess invocation for mkinitcpio.

use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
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
    pub destination: &'a Path,
}

#[derive(Clone)]
pub struct Mkinitcpio {
    pub program: PathBuf,
    pub config: Option<PathBuf>,
}

impl Default for Mkinitcpio {
    fn default() -> Self {
        Self {
            program: PathBuf::from("mkinitcpio"),
            config: None,
        }
    }
}

impl BuildRunner for Mkinitcpio {
    fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
        Some(Box::new(self.clone()))
    }

    fn generator(&self) -> Option<&'static str> {
        Some("mkinitcpio")
    }

    fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()> {
        let mut command = Command::new(&self.program);
        command.args(["--kernel", request.version, "--nopost"]);
        let directory = tempfile::tempdir_in(request.destination.parent().expect("job directory"))?;
        command.arg("--builddir").arg(directory.path());
        if let Some(config) = &self.config {
            command.arg("--config").arg(config);
        }
        if request.variant == BootVariant::Fallback {
            command.args(["--skiphooks", "autodetect"]);
        }
        match request.output {
            BuildOutput::Linux => {
                crate::generators::run_generator(
                    command.arg("--generate").arg(request.destination),
                    request,
                )?;
            }
            BuildOutput::Uki { .. } => {
                let initramfs = directory.path().join("initramfs.img");
                crate::generators::run_generator(
                    command.arg("--generate").arg(&initramfs),
                    request,
                )?;
                crate::generators::assemble_uki(request, &initramfs, None)?;
            }
        }
        Ok(())
    }
}
