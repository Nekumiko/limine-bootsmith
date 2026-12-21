//! mkinitcpio adapter.
use crate::build::{BuildOutput, BuildRequest, BuildRunner};
use limine_bootsmith_core::managed::BootVariant;
use std::{io, path::PathBuf, process::Command};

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
        let directory = tempfile::tempdir_in(request.workspace)?;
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
