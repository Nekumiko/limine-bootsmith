//! Installed-menu verification. Resolve each target and locator independently,
//! share reads only by bound identity, and retain every consumer in source order.
use std::{collections::HashMap, io, rc::Rc};

use limine_bootsmith_core::deployment::{
    ArtifactBinding, BootVolumeContext, DiskResolver, ManagedDigests, ObservedArtifact,
};
use limine_config::{
    TextRange,
    check::{CheckReport, check_for_verification},
    semantic::{
        Blake2bDigest, BootTarget, DefaultEntrySelector, DetachedFile, FileRole, ResourceRef,
        SemanticConfig,
    },
};

use super::{Outcome, settings::Settings};

pub struct Entry {
    pub line: TextRange,
    pub selector: Option<DefaultEntrySelector>,
}

#[derive(Clone)]
pub struct Reference {
    pub target: BootTarget,
    pub entry: Option<Rc<Entry>>,
    pub uri: Rc<str>,
    pub role: FileRole,
    pub span: TextRange,
}

enum Expectation {
    Missing,
    Digest(Blake2bDigest),
    Invalid,
}

struct Consumer {
    reference: Reference,
    expected: Expectation,
}

pub enum Problem {
    Remote,
    Missing { managed: bool },
    Unresolved(String),
    Unreadable(io::Error),
    InventoryMismatch,
    Inventory(io::Error),
    MissingChecksum,
    ChecksumMismatch,
}

pub struct Issue {
    pub problem: Problem,
    pub references: Vec<Reference>,
}

#[derive(Default, serde::Serialize)]
pub struct Coverage {
    pub verified_files: usize,
    pub unchecked_files: usize,
    pub failed_files: usize,
    pub missing_references: usize,
    pub unresolved_references: usize,
    pub remote_references: usize,
}

#[derive(Default)]
pub struct Verification {
    pub coverage: Coverage,
    pub issues: Vec<Issue>,
}

struct Locator {
    target: BootTarget,
    file: DetachedFile,
    uri: Rc<str>,
    consumers: Vec<Consumer>,
}

impl Locator {
    fn bind(
        &self,
        resolver: &DiskResolver,
        inventory: &ManagedDigests,
    ) -> Result<ArtifactBinding, Problem> {
        let locator = self.file.checksum_target();
        if matches!(locator.resource(), ResourceRef::Tftp(_)) {
            return Err(Problem::Remote);
        }
        match resolver.bind_existing(self.target, locator) {
            Ok(Some(binding)) => Ok(binding),
            Ok(None) => Err(Problem::Missing {
                managed: resolver
                    .destination(self.target, locator)
                    .is_ok_and(|(_, volume, relative)| inventory.tracks(volume, relative)),
            }),
            Err(error) => Err(Problem::Unresolved(error.to_string())),
        }
    }
}

#[derive(Default)]
struct Plan {
    locators: Vec<Locator>,
    invalid: usize,
}

impl Plan {
    fn collect(&mut self, view: &SemanticConfig) {
        let mut indices = HashMap::new();
        let entries = view
            .entry_selectors()
            // Invalid visibility already has a source diagnostic. Continue
            // checking independent entries without scanning conditions per file.
            .filter(|(entry, _)| matches!(entry.visible(), Ok(true)))
            .flat_map(|(entry, selector)| {
                let owner = Rc::new(Entry {
                    line: entry.origin().line,
                    selector,
                });
                entry
                    .file_occurrences()
                    .map(move |file| (file, Some(Rc::clone(&owner))))
            });

        for (file, entry) in view.global_files().map(|file| (file, None)).chain(entries) {
            let Ok(key) = file.checksum_target() else {
                // check_for_verification reports the authored origin.
                self.invalid += 1;
                continue;
            };
            let index = *indices.entry(key).or_insert_with(|| {
                self.locators.push(Locator {
                    target: view.target(),
                    file: file.detach().expect("validated locator"),
                    uri: key.to_string().into(),
                    consumers: Vec::new(),
                });
                self.locators.len() - 1
            });
            let locator = &mut self.locators[index];
            let expected = match file.strict() {
                Ok(parsed) => parsed
                    .uri()
                    .digest()
                    .map_or(Expectation::Missing, Expectation::Digest),
                Err(_) => Expectation::Invalid,
            };
            locator.consumers.push(Consumer {
                reference: Reference {
                    target: view.target(),
                    entry,
                    uri: Rc::clone(&locator.uri),
                    role: file.role(),
                    span: file.origin().line,
                },
                expected,
            });
        }
    }

    fn resolve(
        self,
        resolver: &DiskResolver,
        inventory: &ManagedDigests,
        result: &mut Verification,
    ) -> Vec<LocalFile> {
        let mut indices = HashMap::new();
        let mut files: Vec<LocalFile> = Vec::new();
        for group in self.locators {
            let binding = match group.bind(resolver, inventory) {
                Ok(binding) => binding,
                Err(problem) => {
                    result.issue(
                        problem,
                        group.consumers.into_iter().map(|c| c.reference).collect(),
                    );
                    continue;
                }
            };
            let usage = BindingUse {
                target: group.target,
                file: group.file,
                context: binding.context().clone(),
            };
            let index = *indices
                .entry(binding.identity().clone())
                .or_insert_with(|| {
                    files.push(LocalFile {
                        binding,
                        uses: Vec::new(),
                        consumers: Vec::new(),
                    });
                    files.len() - 1
                });
            files[index].uses.push(usage);
            files[index].consumers.extend(group.consumers);
        }
        files
    }
}

struct BindingUse {
    target: BootTarget,
    file: DetachedFile,
    context: BootVolumeContext,
}

struct LocalFile {
    binding: ArtifactBinding,
    uses: Vec<BindingUse>,
    consumers: Vec<Consumer>,
}

enum Verdict {
    Unchecked,
    Verified,
    Failed,
}

impl Verification {
    fn issue(&mut self, problem: Problem, references: Vec<Reference>) {
        if references.is_empty() {
            return;
        }
        let count = references.len();
        match problem {
            Problem::Remote => self.coverage.remote_references += count,
            Problem::Missing { .. } => self.coverage.missing_references += count,
            Problem::Unresolved(_) => self.coverage.unresolved_references += count,
            _ => {}
        }
        self.issues.push(Issue {
            problem,
            references,
        });
    }

    fn assess(
        &mut self,
        file: &LocalFile,
        digest: Blake2bDigest,
        inventory: &ManagedDigests,
    ) -> Verdict {
        let all = || file.consumers.iter().map(|c| c.reference.clone()).collect();
        let mut verdict = match inventory.expected(file.binding.identity()) {
            Ok(Some(expected)) if expected != digest => {
                self.issue(Problem::InventoryMismatch, all());
                Verdict::Failed
            }
            Err(error) => {
                self.issue(Problem::Inventory(error), all());
                Verdict::Failed
            }
            Ok(Some(_)) => Verdict::Verified,
            Ok(None) => Verdict::Unchecked,
        };
        let mut missing = Vec::new();
        let mut mismatches = Vec::new();
        for consumer in &file.consumers {
            match consumer.expected {
                Expectation::Missing => missing.push(consumer.reference.clone()),
                Expectation::Digest(value) if value != digest => {
                    mismatches.push(consumer.reference.clone());
                    verdict = Verdict::Failed;
                }
                Expectation::Digest(_) if matches!(verdict, Verdict::Unchecked) => {
                    verdict = Verdict::Verified
                }
                Expectation::Digest(_) => {}
                // The strict source check reports this error at the suffix.
                Expectation::Invalid => verdict = Verdict::Failed,
            }
        }
        self.issue(Problem::MissingChecksum, missing);
        self.issue(Problem::ChecksumMismatch, mismatches);
        verdict
    }
}

/// Check the supplied menu snapshot and verify files from the same semantic
/// views. The caller must recheck the deployed menu and journal before reporting.
pub fn verify<'a>(
    settings: &Settings,
    source: &'a [u8],
    targets: &[BootTarget],
    visit: impl FnMut(&SemanticConfig),
) -> Outcome<(CheckReport<'a>, Verification)> {
    verify_with(settings, source, targets, visit, ArtifactBinding::observe)
}

fn verify_with<'a>(
    settings: &Settings,
    source: &'a [u8],
    targets: &[BootTarget],
    mut visit: impl FnMut(&SemanticConfig),
    mut observe: impl FnMut(&ArtifactBinding) -> io::Result<ObservedArtifact>,
) -> Outcome<(CheckReport<'a>, Verification)> {
    let mut plan = Plan::default();
    let report = check_for_verification(source, targets, |view| {
        visit(view);
        plan.collect(view);
    });
    let mut result = Verification::default();
    result.coverage.unresolved_references = plan.invalid;
    if plan.locators.is_empty() {
        return Ok((report, result));
    }
    let resolver = settings.resolver(targets)?.in_transaction();
    let inventory = ManagedDigests::read(&settings.boot, &settings.config)?;
    let files = plan.resolve(&resolver, &inventory, &mut result);

    let mut observations = Vec::new();
    for mut file in files {
        if file.uses.len() > 1 {
            file.consumers
                .sort_by_key(|c| (c.reference.target, c.reference.span.start()));
        }
        let verdict = match observe(&file.binding) {
            Ok(observed) => {
                let verdict = result.assess(&file, observed.digest(), &inventory);
                observations.push((file.uses, observed));
                verdict
            }
            Err(error) => {
                result.issue(
                    Problem::Unreadable(error),
                    file.consumers.into_iter().map(|c| c.reference).collect(),
                );
                Verdict::Failed
            }
        };
        match verdict {
            Verdict::Failed => result.coverage.failed_files += 1,
            Verdict::Verified => result.coverage.verified_files += 1,
            Verdict::Unchecked => result.coverage.unchecked_files += 1,
        }
    }

    if !observations.is_empty()
        && inventory != ManagedDigests::read(&settings.boot, &settings.config)?
    {
        return Err(io::Error::other(
            "managed inventory changed during verification. Retry menu check --verify",
        )
        .into());
    }
    for (uses, observation) in observations {
        for usage in uses {
            let locator = usage.file.checksum_target();
            let reason = match resolver.still_observed(
                usage.target,
                locator,
                &usage.context,
                &observation,
            ) {
                Ok(true) => continue,
                Ok(false) => "changed during verification".to_owned(),
                Err(error) => format!("could not be revalidated: {error}"),
            };
            return Err(
                io::Error::other(format!("{locator} {reason}. Retry menu check --verify")).into(),
            );
        }
    }
    Ok((report, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_bootsmith_core::deployment::{hash_bytes, layout};
    use std::fs;

    #[test]
    fn one_read_per_bound_file_across_targets_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.boot = dir.path().into();
        settings.config = dir.path().join("limine.conf");
        let digest = hash_bytes(b"kernel");
        for name in ["shared", "other"] {
            fs::write(dir.path().join(name), b"kernel").unwrap();
        }
        let text = format!(
            "/A\nprotocol: linux\npath: boot():/shared#{digest}\n/B\nprotocol: linux\npath: boot(1):/shared#{digest}\n/C\nprotocol: linux\npath: boot():/other#{digest}\n"
        );
        let targets = [
            "UEFI/x86-64/x86-64".parse().unwrap(),
            "UEFI/aarch64/aarch64".parse().unwrap(),
        ];
        fs::write(&settings.config, &text).unwrap();
        let mut reads = Vec::new();
        let (_, result) = verify_with(
            &settings,
            text.as_bytes(),
            &targets,
            |_| {},
            |binding| {
                reads.push(binding.host_path().to_owned());
                binding.observe()
            },
        )
        .unwrap();
        assert_eq!(reads, [dir.path().join("shared"), dir.path().join("other")]);
        assert_eq!(result.coverage.verified_files, 2);
        assert!(result.issues.is_empty());
    }

    #[test]
    fn changing_inventory_invalidates_an_otherwise_unchanged_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.boot = dir.path().into();
        settings.config = dir.path().join("limine.conf");
        let digest = hash_bytes(b"kernel");
        let relative = format!("EFI/Bootsmith/configured/kernel/261227-{digest}.bin");
        let path = dir.path().join(&relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"kernel").unwrap();
        let state = layout::state(dir.path(), dir.path());
        fs::create_dir_all(&state).unwrap();
        let inventory = state.join(layout::INVENTORY);
        let header = format!("installation = \"{}\"\n[assets]\n", hash_bytes(b""));
        fs::write(
            &inventory,
            format!(
                "{header}{relative:?} = {{ digest = \"{digest}\", role = \"configured/kernel\" }}\n"
            ),
        )
        .unwrap();
        let menu = format!("/Linux\nprotocol: linux\npath: boot():/{relative}\n");
        fs::write(&settings.config, &menu).unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let result = verify_with(
            &settings,
            menu.as_bytes(),
            &[target],
            |_| {},
            |binding| {
                let observation = binding.observe()?;
                fs::write(&inventory, &header)?;
                Ok(observation)
            },
        );
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("inventory changed")
        );
    }

    #[test]
    fn invalidates_earlier_observations_and_each_short_name_alias() {
        for change in ["replace", "rewrite", "remove", "alias"] {
            let dir = tempfile::tempdir().unwrap();
            let mut settings = Settings::default();
            settings.boot = dir.path().into();
            settings.config = dir.path().join("limine.conf");
            let shared = dir.path().join("shared");
            fs::write(&shared, b"kernel").unwrap();
            fs::write(dir.path().join("other"), b"kernel").unwrap();
            let digest = hash_bytes(b"kernel");
            let text = format!(
                "/A\nprotocol: linux\npath: boot():/shared#{digest}\n/B\nprotocol: linux\npath: boot():/other#{digest}\n/C\nprotocol: linux\npath: boot():/SHARED#{digest}\n"
            );
            fs::write(&settings.config, &text).unwrap();
            let target = "UEFI/x86-64/x86-64".parse().unwrap();
            let result = verify_with(
                &settings,
                text.as_bytes(),
                &[target],
                |_| {},
                |binding| {
                    if binding.host_path().ends_with("other") {
                        match change {
                            "replace" => {
                                let new = dir.path().join("new");
                                fs::write(&new, b"kernel")?;
                                fs::rename(new, &shared)?;
                            }
                            "rewrite" => {
                                fs::write(&shared, b"change")?;
                                // Keep this deterministic on coarse timestamp filesystems.
                                fs::File::open(&shared)?.set_modified(std::time::UNIX_EPOCH)?;
                            }
                            "remove" => fs::remove_file(&shared)?,
                            "alias" => fs::write(dir.path().join("SHARED"), b"change")?,
                            _ => unreachable!(),
                        }
                    }
                    binding.observe()
                },
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("Retry menu check"),
                "{change}"
            );
        }
    }
}
