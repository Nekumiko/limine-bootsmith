use std::path::PathBuf;

use super::assets::AssetSource;
use clap::{Args, Parser, Subcommand, ValueEnum};
use limine_bootsmith::{config::semantic::*, managed::MachineId};

#[derive(Parser)]
#[command(
    version,
    about,
    after_help = "Example: limine-bootsmith show 'Arch Linux/linux' --resolve"
)]
pub(super) struct Cli {
    /// Read host deployment settings from FILE.
    #[arg(long, global = true, value_name = "FILE")]
    pub settings: Option<PathBuf>,
    /// Override the boot root for an automatic update.
    #[arg(long, global = true)]
    pub boot_root: Option<PathBuf>,
    /// Override the Limine EFI loader for an automatic update.
    #[arg(long, global = true)]
    pub efi_loader: Option<PathBuf>,
    /// Override the config path for an automatic update.
    #[arg(long, global = true)]
    pub boot_config: Option<PathBuf>,
    /// Use only this initramfs generator, overriding global and per-kernel selections.
    #[arg(long, global = true)]
    pub generator: Option<String>,
    /// Limit concurrent initramfs build jobs.
    #[arg(long, global = true)]
    pub jobs: Option<std::num::NonZeroUsize>,
    /// Override the declared boot targets for an automatic update.
    #[arg(long, global = true)]
    pub boot_target: Vec<BootTarget>,
    /// Emit one versioned JSON result.
    #[arg(long, global = true)]
    pub json: bool,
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
    /// List the effective menu and default for a boot target.
    List(Inspection),
    /// Check the detected menu and targets, or validate a separate configuration.
    Check(Check),
    /// Show an entry's fields, files, and checksums.
    #[command(after_help = "Example: limine-bootsmith show 'Arch Linux/linux' --resolve")]
    Show {
        #[command(flatten)]
        inspection: Inspection,
        #[command(flatten)]
        selection: Selection,
        /// Resolve each boot file to a path on the local host.
        #[arg(long)]
        resolve: bool,
    },
    /// Add a manual Linux or EFI entry.
    #[command(
        after_help = "Example: limine-bootsmith add Linux --kernel 'boot():/vmlinuz' --initrd 'boot():/initramfs.img'"
    )]
    Add(Add),
    /// Change selected fields of an existing entry.
    #[command(
        after_help = "Example: limine-bootsmith edit 'Arch Linux/linux' --title Stable --dry-run"
    )]
    Edit(Edit),
    /// Remove an entry from the config.
    Remove {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        options: EditOptions,
    },
    /// Refresh or clear the artifact checksums written in the config.
    #[command(subcommand)]
    Checksums(Checksums),
    /// Refresh checksums and enrollment without rebuilding kernels.
    Refresh(Refresh),
    /// Set menu order, default, timeout, or module order.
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
        pkgbase: Option<limine_bootsmith::arch::Pkgbase>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Save the current menu as before-repair.conf in Bootsmith state and publish a fresh menu.
    Reset {
        #[arg(long, hide = true, conflicts_with = "dry_run")]
        apply: bool,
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
pub(super) struct Check {
    /// Read FILE or - for stdin. Independent sources need --target or --syntax-only.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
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
    /// Inspect an alternate config.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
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

#[derive(Clone, Debug)]
pub(super) struct ManagedId {
    pub owner: MachineId,
    pub entry: String,
}

impl std::str::FromStr for ManagedId {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (owner, entry) = text.split_once('/').ok_or("expected OWNER/ENTRY")?;
        entry
            .parse::<limine_bootsmith::managed::KernelId>()
            .map_err(|_| "invalid managed entry ID")?;
        Ok(Self {
            owner: owner.parse().map_err(|_| "invalid managed owner ID")?,
            entry: entry.into(),
        })
    }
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

impl From<&DefaultFlags> for DefaultPolicy {
    fn from(flags: &DefaultFlags) -> Self {
        if let Some(selector) = &flags.select_default {
            Self::Select(selector.clone())
        } else if flags.clear_default {
            Self::Clear
        } else if flags.allow_default_change {
            Self::AllowChange
        } else {
            Self::Preserve
        }
    }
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
pub(super) struct Add {
    pub title: String,
    #[command(flatten)]
    pub boot: AddBoot,
    /// Append this initrd in argument order.
    #[arg(long, conflicts_with = "efi")]
    pub initrd: Vec<AssetSource>,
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
    #[arg(long)]
    pub clear_initrds: bool,
    #[arg(long, conflicts_with = "clear_cmdline")]
    pub cmdline: Option<CommandLine>,
    #[arg(long)]
    pub clear_cmdline: bool,
}

#[derive(Args)]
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
    pub entry: Option<DefaultEntrySelector>,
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
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args)]
#[group(id = "refresh_selection", multiple = false)]
pub(super) struct RefreshSelection {
    pub entry: Option<DefaultEntrySelector>,
    #[arg(long, value_name = "OWNER/ENTRY")]
    pub id: Option<ManagedId>,
    #[arg(long)]
    pub all: bool,
}

#[derive(Args)]
pub(super) struct Refresh {
    #[command(flatten)]
    pub selection: RefreshSelection,
    #[arg(long, value_enum)]
    pub role: Option<Role>,
    #[arg(long)]
    pub dry_run: bool,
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

impl From<Source> for DigestSource {
    fn from(choice: Source) -> Self {
        match choice {
            Source::Literal => Self::Literal,
            Source::UseSite => Self::UseSite,
            Source::SharedDefinition => Self::SharedDefinition,
        }
    }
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

impl From<Role> for FileRole {
    fn from(value: Role) -> Self {
        match value {
            Role::Kernel => Self::Kernel,
            Role::Initrd => Self::Initrd,
            Role::Module => Self::Module,
            Role::EfiImage => Self::EfiImage,
            Role::RecoveryAddon => Self::RecoveryAddon,
            Role::DeviceTree => Self::DeviceTree,
            Role::Wallpaper => Self::Wallpaper,
            Role::Font => Self::Font,
        }
    }
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct Position {
    #[arg(long)]
    pub before: Option<DefaultEntrySelector>,
    #[arg(long)]
    pub after: Option<DefaultEntrySelector>,
    #[arg(long)]
    pub into: Option<DefaultEntrySelector>,
    #[arg(long)]
    pub to_root: bool,
}

#[derive(Subcommand)]
pub(super) enum Menu {
    /// Move an entry relative to another menu entry.
    Move {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        position: Position,
        #[command(flatten)]
        options: EditOptions,
    },
    /// Select the default entry or clear the explicit selector.
    Default {
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        entry: Option<DefaultEntrySelector>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Set the menu timeout in seconds, set 'no', or clear the timeout.
    Timeout {
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        seconds: Option<Timeout>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Move or remove a module by its one-based index.
    Module {
        #[command(flatten)]
        selection: Selection,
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
    #[arg(long)]
    pub before: Option<usize>,
    #[arg(long)]
    pub to_end: bool,
    #[arg(long)]
    pub remove: bool,
}

#[derive(Subcommand)]
pub(super) enum Maintenance {
    /// Finish an interrupted enrolled switch or restore the previous pair.
    Recover {
        #[arg(long)]
        restore_previous: bool,
    },
    /// Evaluate retention and delete proven-unused managed assets.
    Prune {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum HookPhase {
    Bootstrap,
    Rebuild,
    #[value(skip)]
    UpdateAll,
    CaptureRemovals,
    /// Update the boot menu and loader without rebuilding kernels.
    #[value(alias = "reconcile-removals")]
    UpdateMenu,
}

impl Operation {
    pub fn prune_all(&self) -> bool {
        matches!(
            self,
            Self::Reset { prune: true, .. } | Self::Cleanup { all: true, .. }
        )
    }

    pub fn dry_run(&self) -> bool {
        match self {
            Self::Storage { .. } => true,
            Self::Add(args) => args.options.dry_run,
            Self::Edit(args) => args.options.dry_run,
            Self::Remove { options, .. } | Self::Deploy { options, .. } => options.dry_run,
            Self::Checksums(Checksums::Refresh { options, .. } | Checksums::Clear(options)) => {
                options.dry_run
            }
            Self::Menu(Menu::Move { options, .. } | Menu::Module { options, .. }) => {
                options.dry_run
            }
            Self::Refresh(args) => args.dry_run,
            Self::Menu(Menu::Default { dry_run, .. } | Menu::Timeout { dry_run, .. })
            | Self::Maintenance(Maintenance::Prune { dry_run })
            | Self::Update { dry_run, .. }
            | Self::Install { dry_run, .. }
            | Self::Reset { dry_run, .. }
            | Self::Rebuild { dry_run, .. }
            | Self::Cleanup { dry_run, .. } => *dry_run,
            _ => false,
        }
    }
}

impl Cli {
    pub fn validate_overrides(&self) -> Result<(), super::output::UsageError> {
        use Operation::*;
        let builds = matches!(
            self.command,
            Install { .. }
                | Update { .. }
                | Rebuild { .. }
                | Reset { .. }
                | Hook {
                    phase: HookPhase::Rebuild | HookPhase::UpdateAll | HookPhase::Bootstrap
                }
        );
        if !builds && (self.generator.is_some() || self.jobs.is_some()) {
            return Err(super::output::UsageError(
                "--generator and --jobs require a build command".into(),
            ));
        }
        let binding = self.boot_config.is_some()
            || self.boot_root.is_some()
            || self.efi_loader.is_some()
            || !self.boot_target.is_empty();
        if !binding {
            return Ok(());
        }
        let supported = match &self.command {
            List(i) | Show { inspection: i, .. } => {
                i.config.is_none() && (i.target.is_none() || self.boot_target.is_empty())
            }
            Check(c) => {
                c.config.is_none()
                    && (self.boot_target.is_empty() || (c.target.is_empty() && !c.syntax_only))
            }
            Hook { .. } | Refresh(_) | Cleanup { .. } | Storage { .. } => true,
            _ => builds,
        };
        if !supported {
            return Err(super::output::UsageError("unsupported or conflicting --boot-root, --boot-config, --efi-loader or --boot-target override for this command".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_applies_unless_preview_requested() {
        let reset = Cli::try_parse_from(["limine-bootsmith", "reset"]).unwrap();
        assert!(!reset.command.dry_run());
        let preview = Cli::try_parse_from(["limine-bootsmith", "reset", "--dry-run"]).unwrap();
        assert!(preview.command.dry_run());
    }
}
