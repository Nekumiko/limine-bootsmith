//! Booster and dracut generator adapters.

use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::build::{BuildOutput, BuildRequest, BuildRunner};
use crate::deployment::EfiImage;
use crate::managed::BootVariant;

#[derive(Clone, Debug)]
pub struct Microcode {
    pub image: Option<PathBuf>,
    pub search: Vec<PathBuf>,
    pub vendor: Option<String>,
    pub warn_if_missing: bool,
}

impl Default for Microcode {
    fn default() -> Self {
        Self {
            image: None,
            search: vec![PathBuf::from("/boot")],
            warn_if_missing: true,
            vendor: fs::read_to_string("/proc/cpuinfo").ok().and_then(|cpu| {
                cpu.lines()
                    .filter_map(|line| line.split_once(':'))
                    .find_map(|(key, value)| {
                        (key.trim() == "vendor_id").then(|| value.trim().into())
                    })
            }),
        }
    }
}

impl Microcode {
    fn select(&self, request: &BuildRequest<'_>) -> io::Result<Option<PathBuf>> {
        use crate::config::semantic::Architecture::{Ia32, X86_64};
        if !matches!(request.cpu, Some(Ia32 | X86_64)) {
            return Ok(None);
        }
        let filename = match self.vendor.as_deref() {
            Some("AuthenticAMD") => Some("amd-ucode.img"),
            Some("GenuineIntel") => Some("intel-ucode.img"),
            _ => None,
        };
        let matching = |path: &Path| {
            filename.is_some_and(|name| path.file_name().is_some_and(|file| file == name))
        };
        let image = if let Some(path) = &self.image {
            Some(path.canonicalize().map_err(|error| {
                io::Error::other(format!("requested microcode {}: {error}", path.display()))
            })?)
        } else if request.early_initrds.iter().any(|path| matching(path)) {
            return Ok(None);
        } else {
            filename.and_then(|name| {
                self.search
                    .iter()
                    .map(|directory| directory.join(name))
                    .find(|path| path.is_file())
            })
        };
        if let Some(image) = image {
            let path = image.canonicalize()?;
            if !path.is_file() || path.metadata()?.len() == 0 {
                return Err(io::Error::other(format!(
                    "{} is not a microcode image",
                    path.display()
                )));
            }
            if request.early_initrds.iter().any(|other| other == &path) {
                return Ok(None);
            }
            Ok(Some(path))
        } else {
            if self.warn_if_missing && filename.is_some() {
                eprintln!(
                    "{} ({}): no standalone x86 microcode image found",
                    request.version, request.variant
                );
            }
            Ok(None)
        }
    }

    fn bundled(&self, path: &Path, uki: bool) -> io::Result<bool> {
        if uki {
            let bytes = fs::read(path)?;
            let pe = EfiImage::parse(&bytes)?;
            Ok(pe
                .section(".ucode")
                .is_some_and(|section| !section.is_empty())
                || pe.section(".initrd").is_some_and(|initrd| {
                    has_early_microcode(io::Cursor::new(initrd)).unwrap_or(false)
                }))
        } else {
            has_early_microcode(File::open(path)?)
        }
    }
}

#[derive(Clone, Debug)]
pub struct Booster {
    pub program: PathBuf,
    pub config: Option<PathBuf>,
    pub modules: Option<PathBuf>,
    pub microcode: Microcode,
}

impl Default for Booster {
    fn default() -> Self {
        Self {
            program: "booster".into(),
            config: None,
            modules: None,
            microcode: Microcode::default(),
        }
    }
}

impl BuildRunner for Booster {
    fn generator(&self) -> Option<&'static str> {
        Some("booster")
    }

    fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
        Some(Box::new(self.clone()))
    }

    fn early_microcode(&self, request: &BuildRequest<'_>) -> io::Result<Option<PathBuf>> {
        if matches!(request.output, BuildOutput::Linux) {
            self.microcode.select(request)
        } else {
            Ok(None)
        }
    }

    fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()> {
        let work = tempfile::tempdir_in(request.workspace)?;
        let image = match request.output {
            BuildOutput::Linux => request.destination.into(),
            BuildOutput::Uki { .. } => work.path().join("initramfs.img"),
        };
        let mut command = Command::new(&self.program);
        command
            .arg("build")
            .arg("--kernel-version")
            .arg(request.version);
        command.env("TMPDIR", work.path());
        if let Some(config) = &self.config {
            command.arg("--config").arg(config);
        }
        if let Some(modules) = &self.modules {
            command
                .arg("--modules-dir")
                .arg(modules.join(request.version));
        }
        if request.variant == BootVariant::Fallback {
            command.arg("--universal");
        }
        run_generator(command.arg(&image), request)?;
        if matches!(request.output, BuildOutput::Uki { .. }) {
            assemble_uki(request, &image, self.microcode.select(request)?.as_deref())?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Dracut {
    pub program: PathBuf,
    pub config: Option<PathBuf>,
    pub microcode: Microcode,
    /// Use dracut's native UEFI build with distro-provided UKI settings.
    pub native_uki: bool,
}

impl Default for Dracut {
    fn default() -> Self {
        Self {
            program: "dracut".into(),
            config: None,
            microcode: Microcode::default(),
            native_uki: false,
        }
    }
}

impl BuildRunner for Dracut {
    fn generator(&self) -> Option<&'static str> {
        Some("dracut")
    }

    fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
        Some(Box::new(self.clone()))
    }

    fn early_microcode(&self, request: &BuildRequest<'_>) -> io::Result<Option<PathBuf>> {
        if !matches!(request.output, BuildOutput::Linux)
            || self.microcode.bundled(request.destination, false)?
        {
            return Ok(None);
        }
        self.microcode.select(request)
    }

    fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()> {
        let native_options = match request.output {
            BuildOutput::Uki {
                stub,
                os_release,
                splash,
                ukify_config,
                ..
            } if self.native_uki => {
                if !request.early_initrds.is_empty() || self.microcode.image.is_some() {
                    return Err(io::Error::other(
                        "dracut native UKI output requires its own early microcode and initrd settings",
                    ));
                }
                for (field, supplied) in [
                    ("os_release", os_release.is_some()),
                    ("ukify_config", ukify_config.is_some()),
                ] {
                    if supplied {
                        return Err(io::Error::other(format!(
                            "dracut native UKI output does not support the {field} override"
                        )));
                    }
                }
                Some((stub, splash))
            }
            _ => None,
        };
        let work = tempfile::tempdir_in(request.workspace)?;
        let image = match request.output {
            BuildOutput::Uki { .. } if native_options.is_none() => {
                work.path().join("initramfs.img")
            }
            _ => request.destination.into(),
        };
        let mut command = Command::new(&self.program);
        command
            .arg("--kver")
            .arg(request.version)
            .arg("--tmpdir")
            .arg(work.path())
            .arg("--logfile")
            .arg(work.path().join("dracut.log"));
        if let Some(config) = &self.config {
            command.arg("--conf").arg(config);
        }
        if request.variant == BootVariant::Fallback {
            command.arg("--no-hostonly");
        }
        if let Some(line) = &request.command_line {
            command.arg("--kernel-cmdline").arg(line.as_str());
        }
        if self.microcode.image.is_some()
            || request.early_initrds.iter().any(|file| {
                file.file_name()
                    .is_some_and(|name| name == "amd-ucode.img" || name == "intel-ucode.img")
            })
        {
            command.arg("--no-early-microcode");
        }
        if let Some((stub, splash)) = native_options {
            command
                .args(["--uefi", "--no-hostonly-cmdline"])
                .arg("--kernel-image")
                .arg(request.kernel_image);
            if let Some(stub) = stub {
                command.arg("--uefi-stub").arg(stub);
            }
            if let Some(splash) = splash {
                command.arg("--uefi-splash-image").arg(splash);
            }
        } else {
            command.arg("--no-uefi");
        }
        run_generator(command.arg(&image), request)?;
        if native_options.is_some() {
            let bytes = fs::read(request.destination)?;
            verify_uki_command_line(&EfiImage::parse(&bytes)?, request)?;
        } else if matches!(request.output, BuildOutput::Uki { .. }) {
            let early = if self.microcode.bundled(&image, false)? {
                None
            } else {
                self.microcode.select(request)?
            };
            assemble_uki(request, &image, early.as_deref())?;
        }
        Ok(())
    }
}

thread_local! {
    static BUILD_LABEL: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[doc(hidden)]
pub fn build_variant_suffix(variant: BootVariant) -> String {
    if variant == BootVariant::Normal {
        String::new()
    } else {
        format!(" ({variant})")
    }
}

pub(crate) fn with_build_label<T>(label: &str, build: impl FnOnce() -> T) -> T {
    let previous = BUILD_LABEL.replace(Some(label.into()));
    let result = build();
    BUILD_LABEL.replace(previous);
    result
}

#[doc(hidden)]
pub fn status_mark(success: bool) -> String {
    use anstyle::{AnsiColor, Style};
    let (mark, color) = if success {
        ('✓', AnsiColor::Green)
    } else {
        ('✗', AnsiColor::Red)
    };
    let style = Style::new().fg_color(Some(color.into())).bold();
    format!("{style}{mark}{style:#}")
}

pub(crate) fn build_message(message: std::fmt::Arguments<'_>) {
    let mut stream = anstream::AutoStream::auto(io::stderr().lock());
    let _ = writeln!(stream, "{message}");
}

pub(crate) fn run_generator(command: &mut Command, request: &BuildRequest<'_>) -> io::Result<()> {
    let program = Path::new(command.get_program())
        .file_name()
        .unwrap_or(command.get_program())
        .to_string_lossy()
        .into_owned();
    let label = BUILD_LABEL.with_borrow(|label| {
        label.clone().unwrap_or_else(|| {
            format!(
                "{program} {}{}",
                request.version,
                build_variant_suffix(request.variant)
            )
        })
    });
    use std::os::unix::process::CommandExt;
    let mut activity = crate::deployment::GeneratorActivity::starting(request.workspace)?;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Err(error) = activity.started(child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let stdout = child.stdout.take().expect("piped generator stdout");
    let stderr = child.stderr.take().expect("piped generator stderr");
    let (status, out, err) = std::thread::scope(|scope| {
        let out = scope.spawn(|| stream_generator(stdout, &label, false));
        let err = scope.spawn(|| stream_generator(stderr, &label, true));
        let status = child.wait();
        (status, out.join(), err.join())
    });
    let status = status?;
    let _ = out.map_err(|_| io::Error::other("generator output reader panicked"))??;
    let last_error = err.map_err(|_| io::Error::other("generator error reader panicked"))??;
    if !status.success() {
        let context = if last_error.is_empty() {
            String::new()
        } else {
            format!(": {last_error}")
        };
        return Err(io::Error::other(format!(
            "{program} failed ({status}){context}"
        )));
    }
    Ok(())
}

fn stream_generator(reader: impl Read, label: &str, diagnostic: bool) -> io::Result<String> {
    let mut reader = BufReader::new(reader);
    let mut bytes = Vec::new();
    let mut last_error = String::new();
    loop {
        bytes.clear();
        // Keep individual writes below libalpm's line buffer.
        if reader.by_ref().take(2048).read_until(b'\n', &mut bytes)? == 0 {
            return Ok(last_error);
        }
        let text = String::from_utf8_lossy(&bytes);
        let text = anstream::adapter::strip_str(text.trim_end_matches(['\r', '\n']))
            .to_string()
            .chars()
            .filter(|ch| !ch.is_control() || *ch == '\t')
            .collect::<String>();
        build_message(format_args!("{label}: {text}"));
        if diagnostic && !text.trim().is_empty() {
            last_error = text;
        }
    }
}

pub(crate) fn assemble_uki(
    request: &BuildRequest<'_>,
    initramfs: &Path,
    microcode: Option<&Path>,
) -> io::Result<()> {
    let BuildOutput::Uki {
        os_release,
        splash,
        stub,
        ukify_config,
    } = request.output
    else {
        return Err(io::Error::other("UKI options are required"));
    };
    let mut command = Command::new("ukify");
    command
        .arg("build")
        .arg("--linux")
        .arg(request.kernel_image)
        .arg("--uname")
        .arg(request.version)
        .arg("--output")
        .arg(request.destination);
    for initrd in request
        .early_initrds
        .iter()
        .map(PathBuf::as_path)
        .chain(microcode)
        .chain([initramfs])
    {
        command.arg("--initrd").arg(initrd);
    }
    command.arg("--cmdline").arg(
        request
            .command_line
            .as_ref()
            .map_or("", |line| line.as_str()),
    );
    for (flag, path) in [
        ("--os-release", os_release),
        ("--splash", splash),
        ("--stub", stub),
        ("--config", ukify_config),
    ] {
        if let Some(path) = path {
            if flag == "--os-release" {
                command.arg(flag).arg(format!("@{}", path.display()));
            } else {
                command.arg(flag).arg(path);
            }
        }
    }
    run_generator(&mut command, request)?;
    let bytes = fs::read(request.destination)?;
    let pe = EfiImage::parse(&bytes)?;
    verify_uki_command_line(&pe, request)?;
    let mut embedded = pe
        .section(".initrd")
        .ok_or_else(|| io::Error::other("UKI is missing the initramfs"))?;
    for initrd in request
        .early_initrds
        .iter()
        .map(PathBuf::as_path)
        .chain(microcode)
        .chain([initramfs])
    {
        let bytes = fs::read(initrd)?;
        embedded = embedded
            .strip_prefix(bytes.as_slice())
            .ok_or_else(|| io::Error::other("UKI initramfs bytes differ from the build outputs"))?;
        // ukify aligns each concatenated initrd to a four-byte boundary.
        let padding = (4 - bytes.len() % 4) % 4;
        if let Some(zeros) = embedded.get(..padding)
            && zeros.iter().all(|byte| *byte == 0)
        {
            embedded = &embedded[padding..];
        }
    }
    if !embedded.is_empty() {
        return Err(io::Error::other("UKI contains unexpected initramfs bytes"));
    }
    Ok(())
}

fn verify_uki_command_line(image: &EfiImage<'_>, request: &BuildRequest<'_>) -> io::Result<()> {
    let embedded = std::str::from_utf8(image.section(".cmdline").unwrap_or_default())
        .map_err(io::Error::other)?
        .trim_end_matches('\0');
    // Native dracut may pad its kernel_cmdline setting with spaces.
    let requested = request
        .command_line
        .as_ref()
        .map_or("", |line| line.as_str());
    if embedded.trim_ascii() != requested.trim_ascii() {
        return Err(io::Error::other(
            "UKI contains a different command line from the build request",
        ));
    }
    Ok(())
}

fn has_early_microcode(mut archive: impl Read + Seek) -> io::Result<bool> {
    let mut offset = 0u64;
    let mut magic = [0; 6];
    loop {
        if let Err(error) = archive.read_exact(&mut magic) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(false);
            }
            return Err(error);
        }
        if !matches!(&magic, b"070701" | b"070702") {
            return Ok(false);
        }
        let mut fields = [0; 104];
        archive.read_exact(&mut fields)?;
        let parse = |range| -> io::Result<usize> {
            usize::from_str_radix(
                std::str::from_utf8(&fields[range]).map_err(io::Error::other)?,
                16,
            )
            .map_err(io::Error::other)
        };
        let size = parse(48..56)?;
        let name_size = parse(88..96)?;
        if !(1..=4096).contains(&name_size) {
            return Err(io::Error::other("invalid early initramfs CPIO filename"));
        }
        let mut name = vec![0; name_size];
        archive.read_exact(&mut name)?;
        if name == b"TRAILER!!!\0" {
            return Ok(false);
        }
        if matches!(
            name.as_slice(),
            b"kernel/x86/microcode/GenuineIntel.bin\0" | b"kernel/x86/microcode/AuthenticAMD.bin\0"
        ) && size != 0
        {
            return Ok(true);
        }
        offset += (110 + name_size).next_multiple_of(4) as u64 + size.next_multiple_of(4) as u64;
        archive.seek(SeekFrom::Start(offset))?;
    }
}
