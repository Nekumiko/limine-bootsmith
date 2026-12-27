use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap::{CommandFactory, FromArgMatches};
use limine_bootsmith_system::application::{self as app, AssetSource, ManagedId};

use limine_config::semantic::*;

#[derive(Parser)]
#[command(
    version,
    about,
    after_help = "Example: limine-bootsmith menu show 'Arch Linux/linux' --resolve"
)]
pub(super) struct Cli {
    /// Emit one versioned JSON result.
    #[arg(long, global = true)]
    pub json: bool,
    /// Choose when to color output.
    #[arg(long, global = true, value_enum, default_value_t)]
    pub color: Color,
    #[command(subcommand)]
    pub command: Operation,
}

#[derive(Clone, Copy, Default, ValueEnum)]
pub(super) enum Color {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Subcommand)]
pub(super) enum Operation {
    /// Work on an explicit file or stdin without accessing deployment settings.
    #[command(subcommand)]
    Config(Config),
    /// Refresh or clear the artifact checksums written in the config.
    #[command(subcommand)]
    Checksums(Checksums),
    /// Refresh checksums and enrollment without rebuilding kernels. Changed managed bytes require repair.
    Refresh(Refresh),
    /// Inspect, edit and restore a deployed menu.
    #[command(subcommand)]
    Menu(Menu),
    /// Update entries from completed manifests.
    #[command(after_help = "Example: limine-bootsmith deploy ./linux.toml --dry-run")]
    Deploy {
        /// TOML manifest paths, or - to read one manifest from stdin.
        #[arg(required = true, value_name = "MANIFEST")]
        manifests: Vec<PathBuf>,
        #[command(flatten)]
        options: EditOptions,
    },
    /// Recover an interrupted publication or clean up unused managed artifacts.
    #[command(subcommand)]
    Maintenance(Maintenance),
    /// Install Bootsmith's Limine loader, build its menu and put it first in UEFI BootOrder.
    Install {
        /// Replace the selected Limine loader and discard all menu entries after backup.
        #[arg(long)]
        force: bool,
        /// Keep the current UEFI boot priority and append any missing entry.
        #[arg(long)]
        preserve_boot_order: bool,
        /// Preview the target ESP and deployment without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Rebuild installed kernels and update the menu. Repair a missing managed loader or install on a clean standard ESP.
    Update {
        /// Check and report the selected inputs without building or writing.
        #[arg(long)]
        dry_run: bool,
        /// Take ownership of uniquely matching menu groups and entries.
        #[arg(long)]
        reuse_matching_entries: bool,
        #[command(flatten)]
        default: DefaultFlags,
    },
    /// Rebuild one kernel or all installed kernels and publish their entries.
    Rebuild {
        /// Kernel package base, for example linux-lts.
        pkgbase: Option<limine_bootsmith_system::arch::Pkgbase>,
        /// Preview changes without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Save the current menu as before-repair.conf in Bootsmith state and publish a fresh menu.
    Reset {
        /// After publication, remove obsolete builds and all unpinned backups, including backups of the live menu and loader. Assumes the configured menu and volume inventory is complete.
        #[arg(long)]
        prune: bool,
        /// Preview the reset without building or writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show managed boot artifact sizes and references without writing.
    Storage {
        /// List each file and its consuming menus.
        #[arg(long)]
        details: bool,
    },
    /// Remove expired backups and unused managed artifacts.
    Cleanup {
        /// Remove obsolete builds and all unpinned backups, including backups of the live menu and loader. Assumes the configured menu and volume inventory is complete.
        #[arg(long)]
        all: bool,
        /// Show what would be removed without writing.
        #[arg(long)]
        dry_run: bool,
        /// Show cleanup candidates and files held for verification.
        #[arg(long)]
        details: bool,
        /// Confirm settings account for every config and volume using the managed artifacts.
        #[arg(long)]
        complete_inventory: bool,
    },
    #[command(hide = true)]
    RecoveryRollback {
        #[arg(value_enum)]
        phase: RecoveryPhase,
    },
    #[command(hide = true)]
    Hook {
        #[arg(value_enum)]
        phase: HookPhase,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum RecoveryPhase {
    Prepare,
    Publish,
}

#[derive(Args)]
#[group(id = "check_args")]
pub(super) struct Check {
    /// Check a boot target in place of the targets in settings (repeatable).
    #[arg(long, value_name = "FIRMWARE/CPU/LOADER")]
    pub target: Vec<String>,
    /// Check syntax without selecting a boot target.
    #[arg(long, conflicts_with = "target")]
    pub syntax_only: bool,
    /// Exit with failure if the report contains warnings.
    #[arg(long)]
    pub warnings_as_errors: bool,
}

#[derive(Args)]
pub(super) struct Inspection {
    /// Inspect a single FIRMWARE/CPU/LOADER boot target.
    #[arg(long)]
    pub target: Option<BootTarget>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct Selection {
    /// Escaped menu path as printed by list.
    pub entry: Option<DefaultEntrySelector>,
    /// Stable managed entry identity, as reported by list --json.
    #[arg(long, value_name = "OWNER/ENTRY")]
    pub id: Option<ManagedId>,
}

#[derive(Args, Default)]
#[group(multiple = false)]
pub(super) struct DefaultFlags {
    /// Allow the existing default to select a different entry.
    #[arg(long)]
    allow_default_change: bool,
    /// Set the default using a menu path in the edited config.
    #[arg(long)]
    select_default: Option<DefaultEntrySelector>,
    /// Clear the default selector and use the first visible entry.
    #[arg(long)]
    clear_default: bool,
}

#[derive(Args)]
pub(super) struct EditOptions {
    /// Preview the change without updating any files.
    #[arg(long)]
    pub dry_run: bool,
    #[command(flatten)]
    pub default: DefaultFlags,
}

#[derive(Args)]
#[group(id = "add_boot", required = true, multiple = false)]
pub(super) struct AddBoot {
    /// Boot a kernel from a path, Limine URI, or asset:name.
    #[arg(long)]
    pub kernel: Option<AssetSource>,
    /// Chainload an EFI image from a path, Limine URI, or asset:name.
    #[arg(long)]
    pub efi: Option<AssetSource>,
}

#[derive(Args)]
#[group(id = "add_args")]
pub(super) struct Add {
    /// Menu entry title.
    pub title: String,
    #[command(flatten)]
    pub boot: AddBoot,
    /// Append this initrd in argument order.
    #[arg(long, conflicts_with = "efi")]
    pub initrd: Vec<AssetSource>,
    /// Set the kernel or loader command line.
    #[arg(long)]
    pub cmdline: Option<CommandLine>,
    /// Add under this menu directory.
    #[arg(long)]
    pub parent: Option<DefaultEntrySelector>,
    #[command(flatten)]
    pub options: EditOptions,
}

#[derive(Args)]
#[group(id = "edit_fields", required = true, multiple = true)]
pub(super) struct EditFields {
    /// Menu entry title.
    #[arg(long)]
    pub title: Option<String>,
    /// Replace the boot file while keeping the protocol.
    #[arg(long, conflicts_with_all = ["kernel", "efi"])]
    pub file: Option<AssetSource>,
    /// Set Linux protocol and kernel URI.
    #[arg(long, conflicts_with = "efi")]
    pub kernel: Option<AssetSource>,
    /// Set EFI chainload protocol and image URI.
    #[arg(long, conflicts_with_all = ["initrd", "clear_initrds"])]
    pub efi: Option<AssetSource>,
    /// Replace the full initrd list in argument order.
    #[arg(long, conflicts_with = "clear_initrds")]
    pub initrd: Vec<AssetSource>,
    /// Remove all initial RAM disks.
    #[arg(long)]
    pub clear_initrds: bool,
    /// Set the kernel or loader command line.
    #[arg(long, conflicts_with = "clear_cmdline")]
    pub cmdline: Option<CommandLine>,
    /// Remove the command line.
    #[arg(long)]
    pub clear_cmdline: bool,
}

#[derive(Args)]
#[group(id = "edit_args")]
pub(super) struct Edit {
    #[command(flatten)]
    pub selection: Selection,
    #[command(flatten)]
    pub fields: EditFields,
    #[command(flatten)]
    pub options: EditOptions,
}

#[derive(Args)]
#[group(id = "checksum_selection", required = true, multiple = false)]
pub(super) struct ChecksumSelection {
    /// Select an entry using the escaped path from list.
    pub entry: Option<DefaultEntrySelector>,
    /// Select a managed entry by OWNER/ENTRY.
    #[arg(long, value_name = "OWNER/ENTRY")]
    pub id: Option<ManagedId>,
    /// Select all applicable artifact references across the configured targets.
    #[arg(long)]
    pub all: bool,
}

#[derive(Args)]
pub(super) struct ChecksumOptions {
    #[command(flatten)]
    pub selection: ChecksumSelection,
    /// Limit changes to one boot file role.
    #[arg(long, value_enum)]
    pub role: Option<Role>,
    /// Preview changes without writing.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args)]
#[group(id = "refresh_selection", multiple = false)]
pub(super) struct RefreshSelection {
    /// Select an entry using the escaped path from list.
    pub entry: Option<DefaultEntrySelector>,
    /// Select a managed entry by OWNER/ENTRY.
    #[arg(long, value_name = "OWNER/ENTRY")]
    pub id: Option<ManagedId>,
    /// Select all applicable artifact references.
    #[arg(long)]
    pub all: bool,
}

#[derive(Args)]
pub(super) struct Refresh {
    #[command(flatten)]
    pub selection: RefreshSelection,
    /// Limit changes to one boot file role.
    #[arg(long, value_enum)]
    pub role: Option<Role>,
    /// Preview changes without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Choose how to edit macro-derived references.
    #[arg(long, value_enum, default_value = "use-site")]
    pub source: Source,
}

#[derive(Subcommand)]
pub(super) enum Checksums {
    /// Calculate BLAKE2b-512 checksums from local artifact bytes.
    #[command(after_help = "Example: limine-bootsmith checksums refresh 'Arch Linux/linux'")]
    Refresh {
        #[command(flatten)]
        options: ChecksumOptions,
        /// Choose how to edit macro-derived references.
        #[arg(long, value_enum, default_value = "literal")]
        source: Source,
    },
    /// Remove a checksum where enrollment and source validation permit it.
    Clear(ChecksumOptions),
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum Source {
    Literal,
    UseSite,
    SharedDefinition,
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum Role {
    Kernel,
    Initrd,
    Module,
    EfiImage,
    RecoveryAddon,
    DeviceTree,
    Wallpaper,
    Font,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct Position {
    /// Place immediately before this entry.
    #[arg(long)]
    pub before: Option<DefaultEntrySelector>,
    /// Place immediately after this entry.
    #[arg(long)]
    pub after: Option<DefaultEntrySelector>,
    /// Move into this directory.
    #[arg(long)]
    pub into: Option<DefaultEntrySelector>,
    /// Move to the top level.
    #[arg(long)]
    pub to_root: bool,
}

#[derive(Subcommand)]
pub(super) enum Menu {
    /// List the effective menu and default for a boot target.
    List(Inspection),
    /// Check menu syntax and target semantics. Use --verify to check deployed files.
    Check {
        #[command(flatten)]
        options: Check,
        /// Compare local files with menu and inventory checksums. Show defaults and affected entries.
        #[arg(long, conflicts_with = "syntax_only")]
        verify: bool,
    },
    /// Show an entry's fields, files, and checksums.
    #[command(after_help = "Example: limine-bootsmith menu show 'Arch Linux/linux' --resolve")]
    Show {
        #[command(flatten)]
        inspection: Inspection,
        #[command(flatten)]
        selection: Selection,
        /// Resolve local paths without hashing files. Use menu check --verify to compare checksums.
        #[arg(long)]
        resolve: bool,
    },
    /// Add a manual Linux or EFI entry.
    #[command(
        after_help = "Example: limine-bootsmith menu add Linux --kernel 'boot():/vmlinuz' --initrd 'boot():/initramfs.img'"
    )]
    Add(Add),
    /// Change selected fields. A rebuild may replace generated titles and boot options.
    #[command(
        after_help = "Example: limine-bootsmith menu edit 'Arch Linux/linux' --title Stable --dry-run"
    )]
    Edit(Edit),
    /// Remove an entry from the config.
    Remove {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        options: EditOptions,
    },
    /// Format the deployed menu without upgrading the loader.
    Fmt {
        /// Report whether formatting differs without writing.
        #[arg(long)]
        check: bool,
    },
    /// Inspect or restore rolling limine.conf backups.
    #[command(subcommand)]
    Backup(Backup),
    /// Move an entry relative to another menu entry.
    Order {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        position: Position,
        #[command(flatten)]
        options: EditOptions,
    },
    /// Select the default entry or clear the explicit selector.
    Default {
        /// Select an entry using the escaped path from list.
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        entry: Option<DefaultEntrySelector>,
        /// Remove the explicit setting.
        #[arg(long)]
        clear: bool,
        /// Preview changes without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Set the menu timeout in seconds, set 'no', or clear the timeout.
    Timeout {
        /// Delay in seconds, or no to disable automatic boot.
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        seconds: Option<Timeout>,
        /// Remove the explicit setting.
        #[arg(long)]
        clear: bool,
        /// Preview changes without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Move or remove a module by its one-based index.
    Module {
        #[command(flatten)]
        selection: Selection,
        /// One-based module index.
        #[arg(long)]
        index: usize,
        #[command(flatten)]
        action: ModuleAction,
        #[command(flatten)]
        options: EditOptions,
    },
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct ModuleAction {
    /// Move before this one-based module index.
    #[arg(long)]
    pub before: Option<usize>,
    /// Move the module to the end.
    #[arg(long)]
    pub to_end: bool,
    /// Remove the selected module.
    #[arg(long)]
    pub remove: bool,
}

#[derive(Subcommand)]
pub(super) enum Maintenance {
    /// Finish an interrupted enrolled switch or restore the previous pair.
    Recover {
        /// Restore the prior loader and menu pair.
        #[arg(long)]
        restore_previous: bool,
    },
    /// Evaluate retention and delete proven-unused managed assets.
    Prune {
        /// Preview changes without writing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum HookPhase {
    Bootstrap,
    Rebuild,
    CaptureRemovals,
    /// Update the boot menu and loader without rebuilding kernels.
    UpdateMenu,
}

#[derive(Args)]
struct Binding {
    /// Override the boot root for this deployment.
    #[arg(long, global = true)]
    pub boot_root: Option<PathBuf>,
    /// Override the Limine EFI loader for this deployment.
    #[arg(long, global = true)]
    pub efi_loader: Option<PathBuf>,
    /// Override the config path for this deployment.
    #[arg(long, global = true)]
    pub boot_config: Option<PathBuf>,
    /// Override the declared boot targets for this deployment.
    #[arg(long, global = true)]
    pub boot_target: Vec<BootTarget>,
}
#[derive(Args)]
struct Build {
    /// Use only this initramfs generator, overriding global and per-kernel selections.
    #[arg(long, global = true)]
    pub generator: Option<String>,
    /// Limit concurrent initramfs build jobs.
    #[arg(long, global = true, value_parser = parse_jobs)]
    pub jobs: Option<std::num::NonZeroUsize>,
}
fn parse_jobs(value: &str) -> Result<std::num::NonZeroUsize, &'static str> {
    value
        .parse()
        .map_err(|_| "expected a whole number of jobs greater than zero")
}
#[derive(Subcommand)]
pub(super) enum Backup {
    /// Show retained generations in publication order.
    List,
    /// Print the saved config.
    Show {
        /// Full backup ID from menu backup list.
        id: String,
    },
    /// Compare the active config with a saved one.
    Diff {
        /// Full backup ID from menu backup list.
        id: String,
    },
    /// Publish a saved config without rebuilding kernels.
    Restore {
        /// Full backup ID from menu backup list.
        #[arg(required_unless_present = "previous", conflicts_with = "previous")]
        id: Option<String>,
        /// Select the newest verified backup with different contents.
        #[arg(long)]
        previous: bool,
    },
}
#[derive(Args)]
pub(super) struct FileTarget {
    /// Document path or - for stdin.
    document: PathBuf,
    /// Evaluate for FIRMWARE/CPU/LOADER.
    #[arg(long)]
    target: BootTarget,
}
#[derive(Args)]
pub(super) struct EditFile {
    /// Document path or - for stdin.
    document: PathBuf,
    /// Validate the shared source for this target (repeatable). Edits affect every consumer.
    #[arg(long, required = true)]
    target: Vec<BootTarget>,
}
#[derive(Subcommand)]
pub(super) enum Config {
    /// Validate a file or stdin.
    Check {
        /// Input path or a dash for standard input.
        file: PathBuf,
        #[command(flatten)]
        options: Check,
    },
    /// Format a standalone file. Stdin requires --stdout or --check.
    Fmt {
        /// Input path or a dash for standard input.
        file: PathBuf,
        /// Report whether formatting differs without writing.
        #[arg(long, conflicts_with = "stdout")]
        check: bool,
        /// Print the formatted file instead of replacing it.
        #[arg(long)]
        stdout: bool,
    },
    /// List entries and the default.
    List(FileTarget),
    /// Show an entry.
    Show {
        #[command(flatten)]
        source: FileTarget,
        #[command(flatten)]
        selection: Selection,
    },
    /// Insert a manual entry with Limine URIs.
    Add {
        #[command(flatten)]
        source: EditFile,
        #[command(flatten)]
        add: Add,
    },
    /// Edit shared source. Rebuilding can replace producer-controlled fields.
    Edit {
        #[command(flatten)]
        source: EditFile,
        #[command(flatten)]
        edit: Edit,
    },
    /// Remove a manual entry.
    Remove {
        #[command(flatten)]
        source: EditFile,
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        options: EditOptions,
    },
}
pub(super) struct Invocation {
    pub request: app::Request,
    pub file: Option<PathBuf>,
    pub target: Option<BootTarget>,
    pub edit_targets: Vec<BootTarget>,
    pub stdout: bool,
    pub json: bool,
    pub color: Color,
}
impl Invocation {
    pub fn parse_from(
        args: impl IntoIterator<Item = impl Into<std::ffi::OsString> + Clone>,
    ) -> Result<Self, clap::Error> {
        let command = scoped_command();
        let matches = command.try_get_matches_from(args)?;
        let (name, sub) = matches.subcommand().unwrap();
        let cli = Cli::from_arg_matches(&matches)?;
        let mut file = None;
        let mut target = None;
        let mut stdout = false;
        let mut edit_targets = Vec::new();
        let mut source = |s: FileTarget| {
            file = Some(s.document);
            target = Some(s.target);
        };
        use app::Operation as Op;
        let operation = match cli.command {
            Operation::Config(config) => match config {
                Config::Fmt {
                    file: path,
                    stdout: print,
                    check,
                } => {
                    file = Some(path);
                    stdout = print;
                    Op::Format { check }
                }
                Config::Check {
                    file: path,
                    options,
                } => {
                    file = Some(path);
                    Op::Check(options.into())
                }
                Config::List(s) => {
                    source(s);
                    Op::List(app::Inspection { target })
                }
                Config::Show {
                    source: s,
                    selection,
                } => {
                    source(s);
                    Op::Show {
                        inspection: app::Inspection { target },
                        selection: selection.into(),
                        resolve: false,
                    }
                }
                Config::Add { source: s, add } => {
                    file = Some(s.document);
                    edit_targets = s.target;
                    Op::Add(add.into())
                }
                Config::Edit { source: s, edit } => {
                    file = Some(s.document);
                    edit_targets = s.target;
                    Op::Edit(edit.into())
                }
                Config::Remove {
                    source: s,
                    selection,
                    options,
                } => {
                    file = Some(s.document);
                    edit_targets = s.target;
                    Op::Remove {
                        selection: selection.into(),
                        options: options.into(),
                    }
                }
            },
            Operation::Menu(menu) => match menu {
                Menu::Fmt { check } => Op::Format { check },
                Menu::Backup(b) => Op::Backup(match b {
                    Backup::List => app::Backup::List,
                    Backup::Show { id } => app::Backup::Show { id },
                    Backup::Diff { id } => app::Backup::Diff { id },
                    Backup::Restore { id, .. } => app::Backup::Restore(
                        id.map_or(app::BackupSelector::Previous, app::BackupSelector::Id),
                    ),
                }),
                Menu::List(value) => Op::List(value.into()),
                Menu::Check { options, verify } => Op::Check(app::Check {
                    verify,
                    ..options.into()
                }),
                Menu::Show {
                    inspection,
                    selection,
                    resolve,
                } => Op::Show {
                    inspection: inspection.into(),
                    selection: selection.into(),
                    resolve,
                },
                Menu::Add(value) => Op::Add(value.into()),
                Menu::Edit(value) => Op::Edit(value.into()),
                Menu::Remove { selection, options } => Op::Remove {
                    selection: selection.into(),
                    options: options.into(),
                },
                Menu::Order {
                    selection,
                    position,
                    options,
                } => Op::Menu(app::Menu::Move {
                    selection: selection.into(),
                    position: position.into(),
                    options: options.into(),
                }),
                Menu::Default {
                    entry,
                    clear,
                    dry_run,
                } => Op::Menu(app::Menu::Default {
                    entry,
                    clear,
                    dry_run,
                }),
                Menu::Timeout {
                    seconds,
                    clear,
                    dry_run,
                } => Op::Menu(app::Menu::Timeout {
                    seconds,
                    clear,
                    dry_run,
                }),
                Menu::Module {
                    selection,
                    index,
                    action,
                    options,
                } => Op::Menu(app::Menu::Module {
                    selection: selection.into(),
                    index,
                    action: action.into(),
                    options: options.into(),
                }),
            },
            Operation::Checksums(value) => Op::Checksums(value.into()),
            Operation::Refresh(value) => Op::Refresh(value.into()),
            Operation::Deploy { manifests, options } => Op::Deploy {
                manifests,
                options: options.into(),
            },
            Operation::Maintenance(value) => Op::Maintenance(value.into()),
            Operation::Install {
                force,
                preserve_boot_order,
                dry_run,
            } => Op::Install {
                force,
                preserve_boot_order,
                dry_run,
            },
            Operation::Update {
                dry_run,
                reuse_matching_entries,
                default,
            } => Op::Update {
                dry_run,
                reuse_matching_entries,
                default: default.into(),
            },
            Operation::Rebuild { pkgbase, dry_run } => Op::Rebuild { pkgbase, dry_run },
            Operation::Reset { prune, dry_run } => Op::Reset { prune, dry_run },
            Operation::Storage { details } => Op::Storage { details },
            Operation::Cleanup {
                all,
                dry_run,
                details,
                complete_inventory,
            } => Op::Cleanup {
                all,
                dry_run,
                details,
                complete_inventory,
            },
            Operation::RecoveryRollback { phase } => Op::RecoveryRollback {
                phase: phase.into(),
            },
            Operation::Hook { phase } => Op::Hook {
                phase: phase.into(),
            },
        };
        let mut request = app::Request::new(operation);
        if name != "config" {
            if let Some(path) = std::env::var_os(app::settings::OUTPUT_DIR_ENV) {
                request.destination = app::Destination::LocalOutput(path.into())
            }
            request.settings = sub.get_one::<PathBuf>("settings").cloned();
            let scope = if name == "menu" {
                sub.subcommand().expect("menu operation")
            } else {
                (name, sub)
            };
            if accepts_binding(scope.0) {
                let binding = Binding::from_arg_matches(scope.1)?;
                request.boot_root = binding.boot_root;
                request.boot_config = binding.boot_config;
                request.efi_loader = binding.efi_loader;
                request.boot_target = binding.boot_target;
            }
            if builds(name) {
                let build = Build::from_arg_matches(sub)?;
                request.generator = build.generator;
                request.jobs = build.jobs;
            }
        }
        let usage = |message| clap::Error::raw(clap::error::ErrorKind::ArgumentConflict, message);
        if !request.boot_target.is_empty()
            && match &request.command {
                Op::List(i) | Op::Show { inspection: i, .. } => i.target.is_some(),
                Op::Check(c) => !c.target.is_empty() || c.syntax_only,
                _ => false,
            }
        {
            return Err(usage(
                "--boot-target conflicts with --target or --syntax-only",
            ));
        }
        if matches!(
            request.command,
            Op::Hook {
                phase: app::HookPhase::CaptureRemovals | app::HookPhase::UpdateMenu
            }
        ) && (request.jobs.is_some() || request.generator.is_some())
        {
            return Err(usage("--generator and --jobs require a build command"));
        }
        Ok(Self {
            request,
            edit_targets,
            file,
            target,
            stdout,
            json: cli.json,
            color: cli.color,
        })
    }
}
impl From<DefaultFlags> for app::DefaultFlags {
    fn from(value: DefaultFlags) -> Self {
        let DefaultFlags {
            allow_default_change,
            select_default,
            clear_default,
        } = value;
        Self {
            allow_default_change,
            select_default,
            clear_default,
        }
    }
}
impl From<EditOptions> for app::EditOptions {
    fn from(value: EditOptions) -> Self {
        let EditOptions { dry_run, default } = value;
        Self {
            dry_run,
            default: default.into(),
        }
    }
}
impl From<AddBoot> for app::AddBoot {
    fn from(value: AddBoot) -> Self {
        let AddBoot { kernel, efi } = value;
        Self { kernel, efi }
    }
}
impl From<Add> for app::Add {
    fn from(value: Add) -> Self {
        let Add {
            title,
            boot,
            initrd,
            cmdline,
            parent,
            options,
        } = value;
        Self {
            title,
            boot: boot.into(),
            initrd,
            cmdline,
            parent,
            options: options.into(),
        }
    }
}
impl From<Edit> for app::Edit {
    fn from(value: Edit) -> Self {
        let Edit {
            selection,
            fields,
            options,
        } = value;
        Self {
            selection: selection.into(),
            fields: fields.into(),
            options: options.into(),
        }
    }
}
impl From<EditFields> for app::EditFields {
    fn from(value: EditFields) -> Self {
        let EditFields {
            title,
            file,
            kernel,
            efi,
            initrd,
            clear_initrds,
            cmdline,
            clear_cmdline,
        } = value;
        Self {
            title,
            file,
            kernel,
            efi,
            initrd,
            clear_initrds,
            cmdline,
            clear_cmdline,
        }
    }
}
impl From<RefreshSelection> for app::RefreshSelection {
    fn from(value: RefreshSelection) -> Self {
        let RefreshSelection { entry, id, all } = value;
        Self { entry, id, all }
    }
}
impl From<Refresh> for app::Refresh {
    fn from(value: Refresh) -> Self {
        let Refresh {
            selection,
            role,
            dry_run,
            source,
        } = value;
        Self {
            selection: selection.into(),
            role: role.map(Into::into),
            dry_run,
            source: source.into(),
        }
    }
}
impl From<ChecksumSelection> for app::ChecksumSelection {
    fn from(value: ChecksumSelection) -> Self {
        let ChecksumSelection { entry, id, all } = value;
        Self { entry, id, all }
    }
}
impl From<ChecksumOptions> for app::ChecksumOptions {
    fn from(value: ChecksumOptions) -> Self {
        let ChecksumOptions {
            selection,
            role,
            dry_run,
        } = value;
        Self {
            selection: selection.into(),
            role: role.map(Into::into),
            dry_run,
        }
    }
}
impl From<Selection> for app::Selection {
    fn from(value: Selection) -> Self {
        let Selection { entry, id } = value;
        Self { entry, id }
    }
}
impl From<Position> for app::Position {
    fn from(value: Position) -> Self {
        let Position {
            before,
            after,
            into,
            to_root,
        } = value;
        Self {
            before,
            after,
            into,
            to_root,
        }
    }
}
impl From<ModuleAction> for app::ModuleAction {
    fn from(value: ModuleAction) -> Self {
        let ModuleAction {
            before,
            to_end,
            remove,
        } = value;
        Self {
            before,
            to_end,
            remove,
        }
    }
}
impl From<Check> for app::Check {
    fn from(value: Check) -> Self {
        let Check {
            target,
            syntax_only,
            warnings_as_errors,
        } = value;
        Self {
            verify: false,
            target,
            syntax_only,
            warnings_as_errors,
        }
    }
}
impl From<Inspection> for app::Inspection {
    fn from(value: Inspection) -> Self {
        Self {
            target: value.target,
        }
    }
}
impl From<Checksums> for app::Checksums {
    fn from(value: Checksums) -> Self {
        match value {
            Checksums::Refresh { options, source } => app::Checksums::Refresh {
                options: options.into(),
                source: source.into(),
            },
            Checksums::Clear(value) => app::Checksums::Clear(value.into()),
        }
    }
}
impl From<Role> for app::Role {
    fn from(value: Role) -> Self {
        match value {
            Role::Kernel => app::Role::Kernel,
            Role::Initrd => app::Role::Initrd,
            Role::Module => app::Role::Module,
            Role::EfiImage => app::Role::EfiImage,
            Role::RecoveryAddon => app::Role::RecoveryAddon,
            Role::DeviceTree => app::Role::DeviceTree,
            Role::Wallpaper => app::Role::Wallpaper,
            Role::Font => app::Role::Font,
        }
    }
}
impl From<Source> for app::Source {
    fn from(value: Source) -> Self {
        match value {
            Source::Literal => app::Source::Literal,
            Source::UseSite => app::Source::UseSite,
            Source::SharedDefinition => app::Source::SharedDefinition,
        }
    }
}
impl From<HookPhase> for app::HookPhase {
    fn from(value: HookPhase) -> Self {
        match value {
            HookPhase::Bootstrap => app::HookPhase::Bootstrap,
            HookPhase::Rebuild => app::HookPhase::Rebuild,
            HookPhase::CaptureRemovals => app::HookPhase::CaptureRemovals,
            HookPhase::UpdateMenu => app::HookPhase::UpdateMenu,
        }
    }
}
impl From<RecoveryPhase> for app::RecoveryPhase {
    fn from(value: RecoveryPhase) -> Self {
        match value {
            RecoveryPhase::Prepare => app::RecoveryPhase::Prepare(Vec::new()),
            RecoveryPhase::Publish => app::RecoveryPhase::Publish,
        }
    }
}
impl From<Maintenance> for app::Maintenance {
    fn from(value: Maintenance) -> Self {
        match value {
            Maintenance::Recover { restore_previous } => {
                app::Maintenance::Recover { restore_previous }
            }
            Maintenance::Prune { dry_run } => app::Maintenance::Prune { dry_run },
        }
    }
}

fn builds(name: &str) -> bool {
    matches!(name, "install" | "update" | "rebuild" | "reset" | "hook")
}

fn accepts_binding(name: &str) -> bool {
    builds(name)
        || matches!(
            name,
            "refresh" | "cleanup" | "storage" | "check" | "list" | "show" | "fmt" | "backup"
        )
}

fn add_binding(cmd: clap::Command) -> clap::Command {
    if accepts_binding(cmd.get_name()) {
        Binding::augment_args(cmd)
    } else {
        cmd
    }
}

pub(super) fn scoped_command() -> clap::Command {
    Cli::command().mut_subcommands(|cmd| {
        if cmd.get_name() == "config" {
            return cmd;
        }
        let cmd = cmd.arg(
            clap::Arg::new("settings")
                .long("settings")
                .help("Read deployment settings from FILE")
                .value_name("FILE")
                .global(true)
                .value_parser(clap::value_parser!(PathBuf)),
        );
        if cmd.get_name() == "menu" {
            return cmd.mut_subcommands(add_binding);
        }
        let cmd = if builds(cmd.get_name()) {
            Build::augment_args(cmd)
        } else {
            cmd
        };
        add_binding(cmd)
    })
}

#[test]
fn command_scopes_are_consistent() {
    scoped_command().debug_assert();
    for invalid in [
        &["--jobs", "1", "update"][..],
        &["menu", "list", "--generator", "booster"],
        &[
            "config",
            "list",
            "file",
            "--target",
            "UEFI/x86-64/x86-64",
            "--settings",
            "s",
        ],
        &["menu", "backup", "restore"],
        &["menu", "backup", "restore", "x", "--previous"],
        &["menu", "backup", "list", "--jobs", "1"],
        &["hook", "update-menu", "--jobs", "1"],
        &["config", "fmt", "-", "--stdout", "--check"],
    ] {
        assert!(
            Invocation::parse_from(std::iter::once("bootsmith").chain(invalid.iter().copied()))
                .is_err(),
            "{invalid:?}"
        );
    }
}
