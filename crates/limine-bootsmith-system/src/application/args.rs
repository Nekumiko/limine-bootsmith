use std::path::PathBuf;

use super::assets::AssetSource;

use limine_bootsmith_core::managed::MachineId;
use limine_config::semantic::*;

pub struct Request {
    pub host: super::Host,
    pub observer: crate::build::Observer,
    pub settings: Option<PathBuf>,
    pub boot_root: Option<PathBuf>,
    pub efi_loader: Option<PathBuf>,
    pub boot_config: Option<PathBuf>,
    pub generator: Option<String>,
    pub jobs: Option<std::num::NonZeroUsize>,
    pub boot_target: Vec<BootTarget>,
    pub command: Operation,
    pub destination: Destination,
}
#[derive(Clone, Debug)]
pub enum Destination {
    Installed,
    LocalOutput(PathBuf),
    SnapshotOverlay,
}
impl Request {
    pub fn new(command: Operation) -> Self {
        let destination = if matches!(command, Operation::RecoveryRollback { .. }) {
            Destination::SnapshotOverlay
        } else {
            Destination::Installed
        };
        Self {
            host: Default::default(),
            observer: Default::default(),
            command,
            destination,
            settings: None,
            boot_root: None,
            efi_loader: None,
            boot_config: None,
            generator: None,
            jobs: None,
            boot_target: Vec::new(),
        }
    }
}

pub enum Operation {
    Format {
        check: bool,
    },
    Backup(Backup),
    /// List the effective menu and default for a boot target.
    List(Inspection),
    /// Check the detected menu and targets, or validate a separate configuration.
    Check(Check),
    /// Show an entry's fields, files, and checksums.
    Show {
        inspection: Inspection,
        selection: Selection,
        /// Resolve each boot file to a path on the local host.
        resolve: bool,
    },
    /// Add a manual Linux or EFI entry.
    Add(Add),
    /// Change selected fields of an existing entry.
    Edit(Edit),
    /// Remove an entry from the config.
    Remove {
        selection: Selection,
        options: EditOptions,
    },
    /// Refresh or clear the artifact checksums written in the config.
    Checksums(Checksums),
    /// Refresh checksums and enrollment without rebuilding kernels.
    Refresh(Refresh),
    /// Set menu order, default, timeout, or module order.
    Menu(Menu),
    /// Update entries from completed manifests.
    Deploy {
        /// TOML manifest paths, or - to read one manifest from stdin.
        manifests: Vec<PathBuf>,
        options: EditOptions,
    },
    /// Recover an interrupted publication or clean up unused managed artifacts.
    Maintenance(Maintenance),
    /// Install Bootsmith's Limine loader, build its menu and put it first in UEFI BootOrder.
    Install {
        /// Replace the selected Limine loader and discard all menu entries after backup.
        force: bool,
        /// Keep the current UEFI boot priority and append any missing entry.
        preserve_boot_order: bool,
        /// Preview the target ESP and deployment without writing.
        dry_run: bool,
    },
    /// Rebuild installed kernels and update the menu. Repair a missing managed loader or install on a clean standard ESP.
    Update {
        /// Check and report the selected inputs without building or writing.
        dry_run: bool,
        /// Take ownership of uniquely matching menu groups and entries.
        reuse_matching_entries: bool,
        default: DefaultFlags,
    },
    /// Rebuild one kernel or all installed kernels and publish their entries.
    Rebuild {
        pkgbase: Option<crate::arch::Pkgbase>,
        dry_run: bool,
    },
    /// Save the current menu as before-repair.conf in Bootsmith state and publish a fresh menu.
    Reset {
        /// After publication, remove obsolete builds and all unpinned backups, including backups of the live menu and loader. Assumes the configured menu and volume inventory is complete.
        prune: bool,
        /// Preview the reset without building or writing.
        dry_run: bool,
    },
    /// Show managed boot artifact sizes and references without writing.
    Storage {
        /// List each file and its consuming menus.
        details: bool,
    },
    /// Remove expired backups and unused managed artifacts.
    Cleanup {
        /// Remove obsolete builds and all unpinned backups, including backups of the live menu and loader. Assumes the configured menu and volume inventory is complete.
        all: bool,
        /// Show what would be removed without writing.
        dry_run: bool,
        /// Show cleanup candidates and files held for verification.
        details: bool,
        /// Confirm settings account for every config and volume using the managed artifacts.
        complete_inventory: bool,
    },
    RecoveryRollback {
        phase: RecoveryPhase,
    },
    Hook {
        phase: HookPhase,
    },
}

pub enum RecoveryPhase {
    Prepare(Vec<PathBuf>),
    Publish,
}

pub struct Check {
    pub verify: bool,
    /// Check a boot target in place of the targets in settings (repeatable).
    pub target: Vec<String>,
    /// Check syntax without selecting a boot target.
    pub syntax_only: bool,
    /// Exit with failure if the report contains warnings.
    pub warnings_as_errors: bool,
}

pub struct Inspection {
    /// Inspect a single FIRMWARE/CPU/LOADER boot target.
    pub target: Option<BootTarget>,
}

pub struct Selection {
    /// Escaped menu path as printed by list.
    pub entry: Option<DefaultEntrySelector>,
    /// Stable managed entry identity, as reported by list --json.
    pub id: Option<ManagedId>,
}

#[derive(Clone, Debug)]
pub struct ManagedId {
    pub owner: MachineId,
    pub entry: String,
}

impl std::str::FromStr for ManagedId {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (owner, entry) = text.split_once('/').ok_or("expected OWNER/ENTRY")?;
        entry
            .parse::<limine_bootsmith_core::managed::KernelId>()
            .map_err(|_| "invalid managed entry ID")?;
        Ok(Self {
            owner: owner.parse().map_err(|_| "invalid managed owner ID")?,
            entry: entry.into(),
        })
    }
}

#[derive(Default)]
pub struct DefaultFlags {
    /// Allow the existing default to select a different entry.
    pub allow_default_change: bool,
    /// Set the default using a menu path in the edited config.
    pub select_default: Option<DefaultEntrySelector>,
    /// Clear the default selector and use the first visible entry.
    pub clear_default: bool,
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

pub struct EditOptions {
    /// Preview the change without updating any files.
    pub dry_run: bool,
    pub default: DefaultFlags,
}

pub struct AddBoot {
    /// Boot a kernel from a path, Limine URI, or asset:name.
    pub kernel: Option<AssetSource>,
    /// Chainload an EFI image from a path, Limine URI, or asset:name.
    pub efi: Option<AssetSource>,
}

pub struct Add {
    pub title: String,
    pub boot: AddBoot,
    /// Append this initrd in argument order.
    pub initrd: Vec<AssetSource>,
    pub cmdline: Option<CommandLine>,
    /// Add under this menu directory.
    pub parent: Option<DefaultEntrySelector>,
    pub options: EditOptions,
}

pub struct EditFields {
    pub title: Option<String>,
    /// Replace the boot file while keeping the protocol.
    pub file: Option<AssetSource>,
    /// Set Linux protocol and kernel URI.
    pub kernel: Option<AssetSource>,
    /// Set EFI chainload protocol and image URI.
    pub efi: Option<AssetSource>,
    /// Replace the full initrd list in argument order.
    pub initrd: Vec<AssetSource>,
    pub clear_initrds: bool,
    pub cmdline: Option<CommandLine>,
    pub clear_cmdline: bool,
}

pub struct Edit {
    pub selection: Selection,
    pub fields: EditFields,
    pub options: EditOptions,
}

pub struct ChecksumSelection {
    pub entry: Option<DefaultEntrySelector>,
    pub id: Option<ManagedId>,
    /// Select all applicable artifact references across the configured targets.
    pub all: bool,
}

pub struct ChecksumOptions {
    pub selection: ChecksumSelection,
    /// Limit changes to one boot file role.
    pub role: Option<Role>,
    pub dry_run: bool,
}

pub struct RefreshSelection {
    pub entry: Option<DefaultEntrySelector>,
    pub id: Option<ManagedId>,
    pub all: bool,
}

pub struct Refresh {
    pub selection: RefreshSelection,
    pub role: Option<Role>,
    pub dry_run: bool,
    pub source: Source,
}

pub enum Checksums {
    /// Calculate BLAKE2b-512 checksums from local artifact bytes.
    Refresh {
        options: ChecksumOptions,
        /// Choose how to edit macro-derived references.
        source: Source,
    },
    /// Remove a checksum where enrollment and source validation permit it.
    Clear(ChecksumOptions),
}

#[derive(Clone, Copy)]
pub enum Source {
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

#[derive(Clone, Copy)]
pub enum Role {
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

pub struct Position {
    pub before: Option<DefaultEntrySelector>,
    pub after: Option<DefaultEntrySelector>,
    pub into: Option<DefaultEntrySelector>,
    pub to_root: bool,
}

pub enum Menu {
    /// Move an entry relative to another menu entry.
    Move {
        selection: Selection,
        position: Position,
        options: EditOptions,
    },
    /// Select the default entry or clear the explicit selector.
    Default {
        entry: Option<DefaultEntrySelector>,
        clear: bool,
        dry_run: bool,
    },
    /// Set the menu timeout in seconds, set 'no', or clear the timeout.
    Timeout {
        seconds: Option<Timeout>,
        clear: bool,
        dry_run: bool,
    },
    /// Move or remove a module by its one-based index.
    Module {
        selection: Selection,
        index: usize,
        action: ModuleAction,
        options: EditOptions,
    },
}

impl Menu {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        let exactly_one = |choices: &[bool]| choices.iter().filter(|&&set| set).count() == 1;
        match self {
            Self::Default { entry, clear, .. } if entry.is_some() == *clear => {
                Err("select a default entry or explicitly clear it")
            }
            Self::Timeout { seconds, clear, .. } if seconds.is_some() == *clear => {
                Err("set a timeout or explicitly clear it")
            }
            Self::Move { position, .. }
                if !exactly_one(&[
                    position.before.is_some(),
                    position.after.is_some(),
                    position.into.is_some(),
                    position.to_root,
                ]) =>
            {
                Err("choose exactly one destination for the entry")
            }
            Self::Module { action, .. }
                if !exactly_one(&[action.before.is_some(), action.to_end, action.remove]) =>
            {
                Err("choose exactly one module action")
            }
            _ => Ok(()),
        }
    }
}

pub struct ModuleAction {
    pub before: Option<usize>,
    pub to_end: bool,
    pub remove: bool,
}

pub enum Maintenance {
    /// Finish an interrupted enrolled switch or restore the previous pair.
    Recover { restore_previous: bool },
    /// Evaluate retention and delete proven-unused managed assets.
    Prune { dry_run: bool },
}

#[derive(Clone, Copy)]
pub enum HookPhase {
    Bootstrap,
    Rebuild,

    CaptureRemovals,
    /// Update the boot menu and loader without rebuilding kernels.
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
            Self::Storage { .. }
            | Self::Backup(Backup::List | Backup::Show { .. } | Backup::Diff { .. })
            | Self::Format { check: true } => true,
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

pub enum Backup {
    List,
    Show { id: String },
    Diff { id: String },
    Restore(BackupSelector),
}
pub enum BackupSelector {
    Id(String),
    Previous,
}
