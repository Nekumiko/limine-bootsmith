//! Build scheduling and command-line inputs shared by distribution adapters.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use serde::{Deserialize, Serialize};

use limine_bootsmith_core::managed::{BootVariant, KernelId, KernelKey};
use limine_config::semantic::{Architecture, CommandLine};
mod runner;
pub use runner::*;
pub fn build_variant_suffix(variant: BootVariant) -> String {
    if variant == BootVariant::Normal {
        String::new()
    } else {
        format!(" ({variant})")
    }
}

/// An installed kernel, independent of the host's package manager.
#[derive(Clone, Debug)]
pub struct KernelInstance {
    pub id: KernelId,
    pub version: String,
    pub image: PathBuf,
    pub flavor: Option<String>,
}

pub struct BuildJob<'a> {
    pub observer: &'a Observer,
    pub kernel: &'a KernelInstance,
    pub variant: BootVariant,
    pub output: &'a KernelOutput,
    pub early_initrds: &'a [PathBuf],
    pub workspace: &'a Path,
    pub destination: &'a Path,
    pub cpu: Option<Architecture>,
    pub command_line: Option<&'a CommandLine>,
}

#[derive(Debug)]
pub struct CompletedBuild {
    pub kernel: KernelInstance,
    pub variant: BootVariant,
    pub generator: Option<&'static str>,
    pub command_line: Option<CommandLine>,
    pub artifacts: BuildArtifacts,
}

#[derive(Debug)]
pub enum BuildArtifacts {
    Linux { initrds: Vec<PathBuf> },
    Uki { image: PathBuf },
}

impl CompletedBuild {
    pub(crate) fn storage_bytes(&self) -> u64 {
        let outputs = match &self.artifacts {
            BuildArtifacts::Linux { initrds } => initrds.as_slice(),
            BuildArtifacts::Uki { image } => std::slice::from_ref(image),
        };
        outputs
            .iter()
            .chain([&self.kernel.image])
            .filter_map(|path| path.metadata().ok())
            .map(|file| file.len())
            .fold(0, u64::saturating_add)
    }
}

impl BuildJob<'_> {
    pub fn request(&self) -> io::Result<BuildRequest<'_>> {
        let mut command_line = self.command_line.cloned();
        let output = match self.output {
            KernelOutput::Linux => BuildOutput::Linux,
            KernelOutput::Uki(options) => {
                if command_line.is_none() {
                    command_line = options.command_line.resolve()?;
                }
                BuildOutput::Uki {
                    os_release: options.os_release.as_deref(),
                    splash: options.splash.as_deref(),
                    stub: options.stub.as_deref(),
                    ukify_config: options.ukify_config.as_deref(),
                }
            }
        };
        Ok(BuildRequest {
            observer: self.observer,
            label: None,
            version: &self.kernel.version,
            variant: self.variant,
            output,
            kernel_image: &self.kernel.image,
            early_initrds: self.early_initrds,
            workspace: self.workspace,
            destination: self.destination,
            cpu: self.cpu,
            command_line,
        })
    }

    fn run(
        &self,
        runner: &mut (impl BuildRunner + ?Sized),
        generator: Option<&'static str>,
    ) -> io::Result<CompletedBuild> {
        let label = format!(
            "{} {} {}{}",
            generator.unwrap_or("generator"),
            self.kernel.id,
            self.kernel.version,
            build_variant_suffix(self.variant)
        );
        let result = self.build(runner, generator, &label);
        if generator.is_some() {
            self.observer.report(Progress::Finished {
                label: &label,
                success: result.is_ok(),
            });
        }
        result
    }

    fn build(
        &self,
        runner: &mut (impl BuildRunner + ?Sized),
        generator: Option<&'static str>,
        label: &str,
    ) -> io::Result<CompletedBuild> {
        let mut request = self.request()?;
        request.label = Some(label.into());
        runner.build(&request)?;
        check_artifact(self.destination)?;
        let artifacts = match request.output {
            BuildOutput::Linux => {
                let extra = runner.early_microcode(&request)?;
                let initrds = self
                    .early_initrds
                    .iter()
                    .cloned()
                    .chain(extra.filter(|path| !self.early_initrds.contains(path)))
                    .chain([self.destination.into()])
                    .collect::<Vec<_>>();
                for path in &initrds {
                    check_artifact(path)?;
                }
                if !self.kernel.image.metadata()?.is_file() {
                    return Err(io::Error::other("kernel image is not a regular file"));
                }
                BuildArtifacts::Linux { initrds }
            }
            BuildOutput::Uki { .. } => BuildArtifacts::Uki {
                image: self.destination.into(),
            },
        };
        Ok(CompletedBuild {
            kernel: self.kernel.clone(),
            variant: self.variant,
            generator,
            command_line: request.command_line,
            artifacts,
        })
    }
}

fn check_artifact(path: &Path) -> io::Result<()> {
    let output = path.symlink_metadata()?;
    if !output.is_file() || output.len() == 0 {
        return Err(io::Error::other(format!(
            "not a nonempty regular build artifact: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Results follow the submitted order. Outputs, and their staging-space cost,
/// remain with the caller until it commits each complete set of variants.
pub fn run_jobs(
    jobs: &[BuildJob<'_>],
    runner: &mut (impl BuildRunner + ?Sized),
    staging: &Path,
    ceiling: Option<NonZeroUsize>,
) -> Vec<io::Result<CompletedBuild>> {
    run_jobs_with_pending_storage(jobs, runner, staging, ceiling, 0)
}

pub(crate) fn run_jobs_with_pending_storage(
    jobs: &[BuildJob<'_>],
    runner: &mut (impl BuildRunner + ?Sized),
    staging: &Path,
    ceiling: Option<NonZeroUsize>,
    pending_copies: u64,
) -> Vec<io::Result<CompletedBuild>> {
    let capacity = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let ceiling = ceiling.map_or(capacity, NonZeroUsize::get);
    schedule(jobs, runner, ceiling, pending_copies, || {
        Resources::read(staging)
    })
}

fn schedule(
    jobs: &[BuildJob<'_>],
    runner: &mut (impl BuildRunner + ?Sized),
    ceiling: usize,
    mut pending_copies: u64,
    resources: impl Fn() -> Resources,
) -> Vec<io::Result<CompletedBuild>> {
    let generator = runner.generator();
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let destinations = jobs
        .iter()
        .map(|job| {
            let parent = job.destination.parent().unwrap_or_else(|| Path::new("."));
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let name = job
                .destination
                .file_name()
                .ok_or_else(|| io::Error::other("missing build output filename"))?;
            let path = parent.canonicalize()?.join(name);
            if !seen.insert(path.clone()) {
                duplicates.insert(path.clone());
            }
            Ok::<_, io::Error>(path)
        })
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        let (completed, receive) = mpsc::channel::<(usize, io::Result<CompletedBuild>)>();
        let mut results: Vec<_> = (0..jobs.len()).map(|_| None).collect();
        let mut running = BTreeMap::<usize, Resources>::new();
        let mut next = 0;
        let mut record = |index: usize, result: io::Result<CompletedBuild>, pending: &mut u64| {
            if let Ok(build) = &result {
                *pending = pending.saturating_add(build.storage_bytes());
            }
            results[index] = Some(result);
        };
        while next < jobs.len() || !running.is_empty() {
            if let Some(job) = jobs.get(next)
                && running.len() < ceiling
            {
                let destination = destinations[next]
                    .as_ref()
                    .map_err(|error| io::Error::new(error.kind(), error.to_string()))
                    .and_then(|path| {
                        if duplicates.contains(path) {
                            Err(io::Error::other(format!(
                                "duplicate build output {}",
                                path.display()
                            )))
                        } else {
                            Ok(())
                        }
                    });
                if let Err(error) = destination {
                    record(next, Err(error), &mut pending_copies);
                    next += 1;
                    continue;
                }
                let limits = resources();
                let estimate = Resources::estimate(job);
                let reserved = running.values().copied().fold(
                    Resources {
                        memory: Some(0),
                        disk: Some(pending_copies),
                    },
                    Resources::add,
                );
                let shortage = limits.shortage(reserved.add(estimate));
                if running.is_empty()
                    && let Some(reason) = shortage
                {
                    record(
                        next,
                        Err(io::Error::other(format!(
                            "insufficient {reason} for one initramfs build"
                        ))),
                        &mut pending_copies,
                    );
                    next += 1;
                    continue;
                }
                if shortage.is_none()
                    && limits.known()
                    && ceiling > 1
                    && let Some(mut worker) = runner.worker()
                {
                    let index = next;
                    let completed = completed.clone();
                    match std::thread::Builder::new().spawn_scoped(scope, move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            job.run(&mut *worker, generator)
                        }))
                        .unwrap_or_else(|_| Err(io::Error::other("initramfs worker panicked")));
                        let _ = completed.send((index, result));
                    }) {
                        Ok(_) => {
                            running.insert(index, estimate);
                        }
                        Err(error) => record(index, Err(error), &mut pending_copies),
                    }
                    next += 1;
                    continue;
                }
                if running.is_empty() {
                    record(next, job.run(runner, generator), &mut pending_copies);
                    next += 1;
                    continue;
                }
            }
            let (index, result) = receive.recv().expect("running worker reports completion");
            running.remove(&index);
            record(index, result, &mut pending_copies);
        }
        results
            .into_iter()
            .map(|result| result.expect("job finished"))
            .collect()
    })
}

#[derive(Clone, Copy, Default)]
struct Resources {
    memory: Option<u64>,
    disk: Option<u64>,
}

impl Resources {
    fn read(path: &Path) -> Self {
        let memory = fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("MemAvailable:"))?
                .split_ascii_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        });
        let memory = match cgroup_headroom() {
            Ok(Some(limit)) => memory.map(|host| host.min(limit)),
            Ok(None) => memory,
            Err(_) => None,
        };
        let disk = File::open(path)
            .ok()
            .and_then(|file| rustix::fs::fstatvfs(&file).ok())
            .map(|stat| stat.f_bavail.saturating_mul(stat.f_frsize));
        Self { memory, disk }
    }

    fn known(self) -> bool {
        self.memory.is_some() && self.disk.is_some()
    }

    fn estimate(job: &BuildJob<'_>) -> Self {
        const MIB: u64 = 1024 * 1024;
        let inputs = std::iter::once(&job.kernel.image)
            .chain(job.early_initrds)
            .filter_map(|path| path.metadata().ok())
            .map(|file| file.len())
            .fold(0u64, u64::saturating_add);
        let (memory, disk) = match job.variant {
            BootVariant::Normal => (768, 384),
            _ => (1536, 1024),
        };
        let copies = if matches!(job.output, KernelOutput::Uki(_)) {
            8
        } else {
            4
        };
        Self {
            memory: Some(memory * MIB),
            disk: Some((disk * MIB).saturating_add(inputs.saturating_mul(copies))),
        }
    }

    fn shortage(self, reservation: Self) -> Option<&'static str> {
        if self
            .memory
            .zip(reservation.memory)
            .is_some_and(|(available, required)| available < required)
        {
            Some("memory")
        } else if self
            .disk
            .zip(reservation.disk)
            .is_some_and(|(available, required)| available < required)
        {
            Some("staging disk space")
        } else {
            None
        }
    }

    fn add(self, other: Self) -> Self {
        Self {
            memory: Some(
                self.memory
                    .unwrap_or(0)
                    .saturating_add(other.memory.unwrap_or(0)),
            ),
            disk: Some(
                self.disk
                    .unwrap_or(0)
                    .saturating_add(other.disk.unwrap_or(0)),
            ),
        }
    }
}

fn cgroup_headroom() -> io::Result<Option<u64>> {
    let groups = fs::read_to_string("/proc/self/cgroup")?;
    let Some(relative) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return Err(io::Error::other("cannot determine cgroup v2 memory limits"));
    };
    let root = Path::new("/sys/fs/cgroup");
    let relative = Path::new(relative);
    if relative
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(io::Error::other("unexpected cgroup path"));
    }
    let mut limit = None;
    for directory in root
        .join(relative)
        .ancestors()
        .take_while(|path| path.starts_with(root))
    {
        let maximum = match fs::read_to_string(directory.join("memory.max")) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // An ancestor may have a limit even if the controller wasn't
                // delegated to this cgroup. An unreadable cgroup fails closed.
                fs::read_to_string(directory.join("cgroup.controllers"))?;
                continue;
            }
            Err(error) => return Err(error),
        };
        if maximum.trim() != "max" {
            let max = maximum.trim().parse::<u64>().map_err(io::Error::other)?;
            let current = fs::read_to_string(directory.join("memory.current"))?
                .trim()
                .parse::<u64>()
                .map_err(io::Error::other)?;
            let available = max.saturating_sub(current);
            limit = Some(limit.map_or(available, |previous: u64| previous.min(available)));
        }
    }
    Ok(limit)
}

/// Ordered selection shared by global and per-kernel build settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "GeneratorInput")]
pub struct GeneratorSelection(pub Vec<String>);

#[derive(Deserialize)]
#[serde(untagged)]
enum GeneratorInput {
    One(String),
    Many(Vec<String>),
}

impl TryFrom<GeneratorInput> for GeneratorSelection {
    type Error = &'static str;

    fn try_from(input: GeneratorInput) -> Result<Self, Self::Error> {
        let names = match input {
            GeneratorInput::One(name) => vec![name],
            GeneratorInput::Many(names) => names,
        };
        if names.is_empty() || names.iter().collect::<BTreeSet<_>>().len() != names.len() {
            return Err("generator requires a nonempty selection of distinct names");
        }
        Ok(Self(names))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KernelRules {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generator: Option<GeneratorSelection>,
    #[serde(flatten)]
    common: LineRule,
    #[serde(default)]
    generators: BTreeMap<String, GeneratorRule>,
    #[serde(default)]
    variants: BTreeMap<String, LineRule>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GeneratorRule {
    #[serde(flatten)]
    common: LineRule,
    #[serde(default)]
    variants: BTreeMap<String, LineRule>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LineRule {
    cmdline: Option<CommandLineRule>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum CommandLineRule {
    Replace(String),
    Append(AppendCommandLine),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AppendCommandLine {
    append: String,
}

impl KernelRules {
    /// Generator names referenced by this selection or its command-line overrides.
    pub fn generator_names(&self) -> impl Iterator<Item = &str> {
        self.generator
            .iter()
            .flat_map(|selection| &selection.0)
            .chain(self.generators.keys())
            .map(String::as_str)
    }

    pub fn validate(&self) -> io::Result<()> {
        self.common.validate()?;
        validate_variants(&self.variants)?;
        for (name, rule) in &self.generators {
            KernelKey::validate_generator(name).map_err(|error| {
                io::Error::other(format!("{name} in command-line rule: {error}"))
            })?;
            rule.common.validate()?;
            validate_variants(&rule.variants)?;
        }
        Ok(())
    }

    pub fn resolve(
        &self,
        shared: Option<&CommandLine>,
        generator: &str,
        variant: BootVariant,
    ) -> io::Result<Option<CommandLine>> {
        let generator = self.generators.get(generator);
        let variant = variant.to_string();
        let mut line = shared.map(ToString::to_string);
        for rule in [
            Some(&self.common),
            generator.map(|rule| &rule.common),
            self.variants.get(&variant),
            generator.and_then(|rule| rule.variants.get(&variant)),
        ]
        .into_iter()
        .flatten()
        {
            match &rule.cmdline {
                Some(CommandLineRule::Replace(replacement)) => line = Some(replacement.clone()),
                Some(CommandLineRule::Append(AppendCommandLine { append }))
                    if let Some(line) = &mut line =>
                {
                    if !line.is_empty() && !append.is_empty() {
                        line.push(' ');
                    }
                    line.push_str(append);
                }
                _ => {}
            }
        }
        line.map(|line| line.parse().map_err(io::Error::other))
            .transpose()
    }
}

fn validate_variants(variants: &BTreeMap<String, LineRule>) -> io::Result<()> {
    for (name, rule) in variants {
        name.parse::<BootVariant>().map_err(io::Error::other)?;
        rule.validate()?;
    }
    Ok(())
}

impl LineRule {
    fn validate(&self) -> io::Result<()> {
        if let Some(rule) = &self.cmdline {
            let text = match rule {
                CommandLineRule::Replace(text)
                | CommandLineRule::Append(AppendCommandLine { append: text }) => text,
            };
            text.parse::<CommandLine>().map_err(io::Error::other)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    #[derive(Clone, Default)]
    struct Runner {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl BuildRunner for Runner {
        fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()> {
            let count = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(count, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(40));
            self.active.fetch_sub(1, Ordering::SeqCst);
            fs::write(request.destination, request.version)
        }
        fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
            Some(Box::new(self.clone()))
        }
    }

    #[test]
    fn memory_and_disk_limits_take_precedence_over_the_cpu_ceiling() {
        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("vmlinuz");
        fs::write(&image, b"kernel").unwrap();
        let kernel = KernelInstance {
            id: "linux".parse().unwrap(),
            version: "6.8".into(),
            image,
            flavor: None,
        };
        let images: Vec<_> = (0..4)
            .map(|job| temp.path().join(format!("image-{job}")))
            .collect();
        let jobs: Vec<_> = images
            .iter()
            .map(|destination| BuildJob {
                observer: &Observer::SILENT,
                workspace: temp.path(),
                kernel: &kernel,
                variant: BootVariant::Normal,
                output: &KernelOutput::Linux,
                early_initrds: &[],
                destination,
                cpu: None,
                command_line: None,
            })
            .collect();

        const MIB: u64 = 1024 * 1024;
        for (memory, disk, peak) in [
            (Some(8192), Some(8192), 4),
            (Some(900), Some(8192), 1),
            (Some(8192), Some(500), 1),
            (None, Some(8192), 1),
        ] {
            let mut runner = Runner::default();
            let results = schedule(&jobs, &mut runner, 4, 0, || Resources {
                memory: memory.map(|value| value * MIB),
                disk: disk.map(|value| value * MIB),
            });
            assert!(results.into_iter().all(|result| result.is_ok()));
            assert_eq!(runner.peak.load(Ordering::SeqCst), peak);
        }

        let mut runner = Runner::default();
        let first = Resources::estimate(&jobs[0]);
        let results = schedule(&jobs, &mut runner, 8, 0, || first);
        assert!(results[0].is_ok());
        assert!(results[1..].iter().all(|result| {
            result
                .as_ref()
                .is_err_and(|error| error.to_string().contains("staging disk space"))
        }));
        let results = schedule(&jobs[..1], &mut runner, 4, 1, || first);
        assert!(results[0].is_err());
    }

    #[test]
    fn a_freed_cpu_slot_starts_the_next_job_before_the_oldest_job_finishes() {
        #[derive(Clone, Default)]
        struct Refill(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

        impl BuildRunner for Refill {
            fn build(&mut self, request: &BuildRequest<'_>) -> io::Result<()> {
                let (started, notify) = &*self.0;
                match request.destination.file_name().unwrap().to_str().unwrap() {
                    "first" => {
                        let (started, _) = notify
                            .wait_timeout_while(
                                started.lock().unwrap(),
                                std::time::Duration::from_secs(2),
                                |started| !*started,
                            )
                            .unwrap();
                        assert!(*started, "the next job did not use the free CPU slot");
                    }
                    "second" => return Err(io::Error::other("generator failed to start")),
                    "third" => {
                        *started.lock().unwrap() = true;
                        notify.notify_one();
                    }
                    _ => unreachable!(),
                }
                fs::write(request.destination, b"finished")
            }

            fn worker(&self) -> Option<Box<dyn BuildRunner + Send>> {
                Some(Box::new(self.clone()))
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let kernel = KernelInstance {
            id: "linux".parse().unwrap(),
            version: "6.8".into(),
            image: temp.path().join("vmlinuz"),
            flavor: None,
        };
        fs::write(&kernel.image, b"kernel").unwrap();
        let paths = ["first", "second", "third"].map(|name| temp.path().join(name));
        let kernels = ["one", "two", "three"].map(|id| KernelInstance {
            id: id.parse().unwrap(),
            ..kernel.clone()
        });
        let jobs = std::array::from_fn::<_, 3, _>(|index| BuildJob {
            observer: &Observer::SILENT,
            workspace: temp.path(),
            kernel: &kernels[index],
            variant: BootVariant::Normal,
            output: &KernelOutput::Linux,
            early_initrds: &[],
            destination: &paths[index],
            cpu: None,
            command_line: None,
        });
        let results = schedule(&jobs, &mut Refill::default(), 2, 0, || Resources {
            memory: Some(4 * 1024 * 1024 * 1024),
            disk: Some(4 * 1024 * 1024 * 1024),
        });
        assert_eq!(results[0].as_ref().unwrap().kernel.id.as_str(), "one");
        assert_eq!(
            results[1].as_ref().unwrap_err().to_string(),
            "generator failed to start"
        );
        assert_eq!(results[2].as_ref().unwrap().kernel.id.as_str(), "three");
        let duplicated = paths[1].as_path();
        let duplicates = [0, 1].map(|index| BuildJob {
            observer: &Observer::SILENT,
            workspace: temp.path(),
            kernel: &kernels[index],
            variant: BootVariant::Normal,
            output: &KernelOutput::Linux,
            early_initrds: &[],
            destination: duplicated,
            cpu: None,
            command_line: None,
        });
        let results = schedule(
            &duplicates,
            &mut Refill::default(),
            2,
            0,
            Resources::default,
        );
        assert!(results.into_iter().all(|result| {
            result
                .unwrap_err()
                .to_string()
                .contains("duplicate build output")
        }));
        assert!(!duplicated.exists());
    }
}
