# Bootsmith user guide

[Getting started](../README.md) · [Arch hooks](../packaging/arch/README.md)

## Inspect and edit a config

On an installed system, run `limine-bootsmith menu check` or `limine-bootsmith menu list`.
Bootsmith looks for its installation record, then direct firmware evidence,
then the standard loader layout. It searches for a sibling menu first.
Use `--boot-root` and `--efi-loader` for another mounted layout. Checking a
menu writes no deployment state and requires no kernel generator. To check
a separate file, specify its target explicitly.

```sh
limine-bootsmith config check ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith config list ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith config show ./limine.conf 'Arch Linux/linux' --target UEFI/x86-64/x86-64
```

`check` expands macros and applies static rules for the selected boot target
based on Limine 12.11.3. It checks URI syntax. Use
`limine-bootsmith menu check --verify` to also read local files and compare
their bytes with menu checksums and managed inventory records. This read-only
check reports missing, unreadable, unresolved and mismatched files as errors.
Remote files and files without a menu checksum produce warnings. The check
does not run generators, fetch remote files or test bootability.
`menu show ENTRY --resolve` resolves local paths. “Present checksum” describes
the menu text and gives no assurance that the bytes match. Repeat `--target` for a shared config or use `--syntax-only` for a
target-independent check. In CI, `--warnings-as-errors` makes warnings fail the
check. `--json` returns diagnostics with a schema version.

Copy the escaped entry path printed by `list` verbatim and quote it in the
shell. A slash, backslash or hash in a title needs the displayed escape.
Repeated `menu add` calls create distinct entries. Identical siblings use
paths such as `Rescue`, `Rescue#1` and `Rescue#2`. Removing or moving a
sibling can renumber these paths. Inspect the menu before retrying an
interrupted addition. When removing a selected default, supply
`--select-default ENTRY` for the resulting menu or use `--clear-default`
to select the first visible row. To edit a manual entry,
use the same `--settings` file for both commands. The `edit` command rejects
`--boot-config` and other boot path overrides. Replace `Rescue`
with a manual entry from that menu.

```sh
limine-bootsmith menu list --settings ./settings.toml
limine-bootsmith menu edit --settings ./settings.toml 'Rescue' --title 'Rescue Linux' --dry-run
```

Only `--color` and `--json` apply globally. Put deployment and build options
after the command, as in `update --settings ./settings.toml --jobs 2`.
Use `menu order` to move an entry. Use `menu default` and `menu timeout`
to change the default or the countdown.

### Formatting

**Use `menu fmt` for installed menus.** A standalone file path cannot prove
that a loader does not use it. The `config` commands never check firmware,
load deployment settings or renew enrollment. Editing a live file directly
can prevent boot. In-place changes reject symlinks, hard links, files under
`/boot` or `/efi`, and recognizable Bootsmith state or deployment trees.
They replace a regular file atomically after checking its identity and contents.

```sh
limine-bootsmith config fmt --check ./limine.conf
limine-bootsmith config fmt --stdout - < ./limine.conf
limine-bootsmith config fmt ./limine.conf
sudo limine-bootsmith menu fmt --check
sudo limine-bootsmith menu fmt
```

Formatting preserves comments, line endings, generated sections and macro
definitions. Ambiguous macro-generated lines retain their spacing. Both
`fmt --check` commands exit 0 for unchanged input, 1 for formatting differences
and 2 on error. A deployed change can affect measured boot. Bootsmith keeps
the installed loader version, renews enrollment and signing when required,
and updates the managed fallback with the menu. It skips publication when
the formatted bytes already match.

For offline edits use Limine URIs and specify the boot target. Replace the
file with `-` and add `--dry-run` to read stdin and print the edited document.
The settings section stays protected even without a settings file.

An offline edit writes the shared source. A single `--target` selects the
view used for editing and validation. Replacing a path containing `${ARCH}`
with a literal changes it for all architectures. Repeat `--target` on
`config add`, `edit` or `remove` to check a shared edit and see its effects
for each target. Selectors must identify the same authored entry across
these views. A valid URI alone cannot establish kernel architecture.

```sh
limine-bootsmith config edit ./limine.conf Rescue --title Backup \
  --target UEFI/x86-64/x86-64 --target UEFI/aarch64/aarch64 --dry-run
```

```sh
limine-bootsmith config add ./limine.conf Rescue --target UEFI/x86-64/x86-64 --kernel 'boot():/rescue'
limine-bootsmith config edit ./limine.conf Rescue --target UEFI/x86-64/x86-64 --title Backup
limine-bootsmith config remove ./limine.conf Backup --target UEFI/x86-64/x86-64
```

## Install Limine

On an x86-64 UEFI system with a GPT EFI System Partition (ESP) mounted at
`/boot`, Bootsmith can deploy the EFI image from the installed Limine
package and build a five-second menu from the installed kernels. Missing
settings and empty TOML both select automatic defaults. Set `hook.cmdline`
or supply `/etc/kernel/cmdline` for offline installs. A live install can
derive arguments from a normal boot when the root device matches the mount.
The first deployment selects a normal kernel entry and builds every installed
kernel. Extra fallback initramfs images and UKI builds are opt-in.

### Manual installation

Install the [Bootsmith CLI](../README.md#getting-started), the Limine package
and an initramfs generator (mkinitcpio, Booster or dracut). Have `efibootmgr`
available to create or prioritize a firmware entry. With
Secure Boot enabled, prepare the [signing tools and keys](#secure-boot) first.
You can manage this installation manually without the hooks package.

For a new installation, run the following commands. The preview is optional.

```sh
sudo limine-bootsmith install --dry-run
sudo limine-bootsmith install
```

The default loader is `/boot/EFI/limine/limine_x64.efi`, with
`limine.conf` alongside it. Bootsmith writes
`EFI/Bootsmith/.state/installation.toml` on the ESP so later updates can verify
ownership and restore a missing
loader. Plain install rejects an unowned loader, an unowned config, and
directories containing another `.efi` file. To install alongside another Limine,
set `loader` and `config` to a separate directory, such as `/boot/EFI/Bootsmith`.
The CachyOS Recovery rollback callbacks require the default paths.

### Switching from another Limine installation

Keep an independent boot route available. Choose one of these paths.

- **Manual replacement.** Preview with `sudo limine-bootsmith install --force --dry-run`.
  To replace the verified loader and start a fresh menu, run
  `sudo limine-bootsmith install --force`. This also resets an already managed menu.
- **Automatic updates.** Follow the [pacman hook instructions](../packaging/arch/README.md).
  The first hooks installation can replace a verified unowned loader at the
  standard path and start a fresh menu. An existing Bootsmith installation
  record protects the managed menu from a reset on reinstall.

Replacing an enrolled loader requires an independent signed fallback with
the same loader bytes and matching config. A free fallback location can
receive a managed copy. An occupied shared fallback
stays untouched. Check the firmware boot order before rebooting.

The sibling menu shadows `/boot/limine.conf` for the primary loader. Legacy
titles, defaults, themes, kernel files and `limine_history` stay with the
original installation. Snapshot sync targeting the root menu will not update
the sibling menu. Coordinated snapshot menu publication and re-enrollment
are separate work. Subsequent updates preserve manual Bootsmith entries.
Set `discover_os = false` or `discover_recovery = false` at the top of the
settings file to skip the corresponding scan.

### Firmware registration

After publishing and verifying the loader and menu, `install` and the hooks
bootstrap put Bootsmith first in UEFI `BootOrder`. Bootsmith reuses an active
entry with the same ESP and loader path and empty load options, or creates one.
Other entries keep their relative order. A first installation on a clean ESP
during an update also takes priority. Routine updates and repairs respect later
changes to the boot order. Running plain `install` again requests first place
without rebuilding an intact managed installation.

Bootsmith reads back the firmware settings. If registration succeeds but another
entry remains first, the command succeeds with a warning and prints the exact
`efibootmgr --bootorder` command for the observed entries. A one-time `BootNext`
selection takes precedence and is left alone. Check `sudo efibootmgr -v` if
the order has changed since the warning. JSON output reports the registered
entry, priority and any suggested command under `result.firmware`.

If Bootsmith cannot confirm registration after publication, the command exits
nonzero. Resolve the reported problem and run the suggested retry command.
For a first installation, `install` requests first place. For a loader repair,
`install --preserve-boot-order` keeps existing priorities and appends the
Bootsmith entry only if missing. Keep the same settings and destination and
omit `--force` to preserve the menu. For a failed hooks installation, use the
[bootstrap retry](../packaging/arch/README.md#retry-a-failed-bootstrap).

### Secure Boot

Install `sbsigntools` for `sbsign` and `sbverify`. When Bootsmith detects
Secure Boot on the target installation, it enrolls the config hash in the loader and
signs the EFI image. It uses the standard sbctl key pair or the key and
certificate in `[enrollment]`. Signature verification checks that certificate.
Administrators must establish firmware trust separately. Bootsmith never
provisions firmware keys. An enrolled installation keeps signing when the
firmware policy is disabled or unreadable. UKI builds use the enrollment
signer by default. Configure `[uki_signing]` to use a separate key pair.

## Update an installation

Use `limine-bootsmith deploy ./linux.toml --settings ./settings.toml` when a
producer has already built the artifacts and supplied a manifest. This checks
and publishes those inputs without generating kernels. Use `update` for a full
host build. Manual updates and Arch hooks use the same deployment state and
lock, so enabling or removing the hooks requires no mode change.

Bootsmith can discover the running loader on a direct UEFI boot with Limine
12.11 or a later 12.x release. `BootCurrent` must point to the running Limine
image on the FAT partition reported by Limine, and that ESP must be mounted at
one path. When discovery fails, set `boot`, `loader`, `config`, `targets`, and
`[esp].filesystem_uuid` explicitly. See the
[settings example](../packaging/arch/settings.toml.example) for an explicit binding.
Save settings to `/etc/limine-bootsmith/settings.toml` or pass `--settings FILE`.

```sh
limine-bootsmith update --dry-run
```

The preview reports selected inputs and planned builds without running the
generators or writing the menu. Run `update` to rebuild installed kernels and
merge their entries into the existing menu. It preserves manual entries,
regenerates the section owned by `[entries]`, and refreshes stale file checksums.
Set `kernel_order` or `group_order` under `[menu]` to put specific kernels or
groups first.

If the menu is missing, `update` builds a fresh one. It can restore a missing
Bootsmith-owned loader and perform a first install on a clean standard ESP.
With an existing menu, Bootsmith publishes successful builds even when another
generator fails for the same kernel. Each generator's normal and fallback images
stay together. A failed build keeps that generator's previous entries in place
when available. The command exits nonzero and
reports `partial` with `--json` when publication completes with failures. A
kernel build failure stops publication of a fresh menu or first install.

Bootsmith checks package ownership and kernel files before planning builds.
If a kernel cannot be inspected, `update` can still rebuild kernels whose
package bases are known to be unique. It preserves uncertain entries, defers
queued removals and exits nonzero for incomplete work. If the unreadable file
is `pkgbase`, any selected kernel could share that identity, so the build
stops. A reset, first installation, fresh menu or snapshot reconciliation
requires a complete inventory.

Check the reported paths and repair the affected kernel packages. Retry the
original command. With `--json`, partial updates and their previews include
the affected paths and known kernel identities under `result.discovery_issues`.
A targeted `rebuild` can proceed independently when its identity is unambiguous.

Before pacman removes a kernel, the hook records its package base even if
another kernel has broken metadata. An unresolved requested identity stops
the transaction. When complete inventory confirms the selected managed
kernel was removed, maintenance looks for a visible, verified normal kernel
of the same installation in menu order. All affected targets must agree.
Explicit settings take precedence. If no safe choice remains, Bootsmith
keeps the previous menu and queue. Inspect `menu list` and retry with
`limine-bootsmith update --select-default ENTRY` using an available entry.
Removing queued entries from the menu requires a complete
inventory. If that check fails, both `rebuild` and its preview report partial
completion and the queue stays intact for retry.

For a partial build, check which previous entries Bootsmith retained and use
the suggested `rebuild` command for each failed kernel. Retry commands include
the original deployment overrides. If firmware registration is also pending,
run the suggested `install` command after resolving the build errors. JSON
output includes warnings, the generator and retry command in each `result.failures` item and, when
applicable, `result.registration_retry`.

```sh
limine-bootsmith refresh
limine-bootsmith refresh 'Arch Linux/linux' --dry-run
limine-bootsmith rebuild linux
limine-bootsmith reset --dry-run
```

- `refresh` updates file checksums and renews EFI enrollment if needed. Use
  `--role wallpaper` or an entry selector to limit its scope.
  Both `refresh` and `checksums refresh` accept changed external files.
  If a managed payload differs from the inventory, rebuild its kernel or
  redeploy its original manifest. A targeted rebuild can publish a working
  kernel while reporting damage to another entry as a partial update.
- `rebuild` regenerates all installed kernels when no package base is given.
- `reset` replaces the menu with a fresh one. When the menu changes, Bootsmith saves
  the existing config, if present, to `before-repair.conf` in the installation
  state directory. An unchanged menu leaves any earlier repair copy intact
  unless you use `--prune`. Set `default_entry` in `[limine]` to select the new default.

## Managed menu entries

Bootsmith keeps ownership information in `#@` source annotations. The visible
`comment:` shows the installed kernel release. It includes the generator when
the title omits it and adds `UKI` for unified kernel images.

```ini
/+Arch Linux
    #@bootsmith group 1234567890abcdef1234567890abcdef
//linux-custom
    #@bootsmith entry linux-custom/booster
    comment: Linux 6.12 · Booster
    protocol: linux
```

This excerpt omits boot paths. A fallback entry adds `fallback` after the
generator on the annotation line. Entries from `[entries]` use
`#@bootsmith-settings` followed by their settings key.

A rebuild reapplies producer-controlled boot options and generated titles.
Edits to these fields in a menu or offline copy may therefore be temporary.
For persistent extra arguments on a packaged kernel, configure its package
base in settings. For example, to append two arguments to Linux, use

```toml
[kernels.linux]
cmdline.append = "quiet splash"
```

Edit settings-owned entries under `[entries]`. A settings override takes
precedence over a handwritten value while active. Removing the override
restores the original displaced value.

Keep annotations with their entries when editing by hand. Leave them out
when copying an entry to make a manual one. Duplicate or malformed ownership
annotations prevent an update. Bootsmith refreshes the generated description
directly below its annotation on rebuild. For a personal description, put an
ordinary `#` note between the annotation and your `comment:` line.

## Recovery

If `update` finds an interrupted first installation, it finishes the pending
file switch and continues with the currently installed kernels. For a failed
hooks installation, use the [bootstrap retry](../packaging/arch/README.md#retry-a-failed-bootstrap).

Use `maintenance recover` to finish a pending on-disk config and loader switch.
Use `maintenance recover --restore-previous` if the pending switch has a usable
previous pair. After recovering the files from an interrupted first install,
rerun `install` to finish firmware registration. After an interrupted loader
repair, use `install --preserve-boot-order` to retain the current priority.

Replacement saves the previous files in a unique directory under
`replacements/` in the installation state directory. While a switch is pending,
use the recovery commands above. For a completed switch, boot independent
recovery media, mount the verified ESP, and use the saved `transaction.toml`
to match each destination and original hash. Restore `old-primary.efi` and
`old-primary.conf` together. If the sibling menu was absent, remove the new
sibling to expose the old root menu. Restore the original installation and
enrollment markers and undo newly created fallback files only after checking
their recorded hashes. Keep referenced assets and backups until both boot
paths have been tested.

See the [Arch installation guide](../packaging/arch/README.md) for pacman hooks and
CachyOS Recovery.

## Boot storage

Use `sudo limine-bootsmith storage` to see the logical size of managed payloads
on the selected ESP. It reads the inventory and retained menus without taking
a writer lock. Add `--details` to see each relative path, consuming menu and
byte offset. Use `--json` for scripts.

This example uses fictional dates and digest prefixes for a standard installation.

```text
EFI/Bootsmith/
├── kernels/linux/
│   ├── vmlinuz/250101-1234abcd.bin
│   └── booster/250101-5678efab.img
├── shared/amd-ucode/250101-abcdef01.img
├── media/wallpaper/250101-2345abcd.qoi
└── .state/
    ├── lock
    ├── inventory.toml
    ├── installation.toml
    ├── machines/
    └── backups/250101-89abcdef/
        ├── limine.conf
        └── limine_x64.efi
```

Bootsmith names files with the UTC publication day (`YYMMDD`) and the first
eight hex digits of the content digest. Collisions extend the prefix by two
digits at a time. Full BLAKE2b-512 checksums remain in the inventory and
checksummed Limine paths. Existing bytes are verified before reuse. An
unchanged file keeps its original name across rebuilds. Use the menu to
identify the active generation, since dates can repeat and clocks can change.

Generator entries share the same kernel for a package and standalone microcode
can serve several kernels. Generated initramfs images live under their generator
name, with `-fallback` for the fallback variant. UKIs use `-uki` and `.efi`.
Configured kernels, initrds, EFI images and device trees use `configured/`.
Explicit references to existing boot files stay external.

For the standard `EFI/limine` installation, the state directory is
`EFI/Bootsmith/.state`. A menu at the ESP root uses `.state/root`. Other
installation directories have separate state under `.state/menus/`. All
writers share one volume lock. Backups and their order index must stay
together. Never rename a generation manually.

### Reading storage totals

The JSON result reports bytes. For example, the three-kernel test fixture
used 23,040 bytes with three copies of a 4,096-byte early image and 14,848
bytes with a single shared copy. The totals below exclude the loader, menu,
backup documents, filesystem overhead and host build store.

```json
{
  "active": 14848,
  "rollback_only": 0,
  "reclaimable": 0,
  "unverifiable": 0,
  "total": 14848,
  "shared_files": 1,
  "blockers": []
}
```

Each tracked path counts once. Active includes files used by other retained
live menus. Rollback-only files have consumers exclusively in retained backups.
Reclaimable follows the current cleanup policy. Unverifiable includes unused
files held because menu coverage is incomplete and files that failed verification.
Missing files contribute zero bytes. A shared file has multiple references.
Use `cleanup --all --dry-run --details` to preview a one-time purge.

## Menu backups

Use the full ID from the selected deployment’s history. The list shows
published backups newest first and marks active config matches, pins,
staged candidates and verification failures. `show` preserves the saved bytes.
If the active menu is missing or unreadable, `list` and `show` still work
and report a warning. The diff goes from the active menu to the saved menu.
These inspections are read-only.

```sh
sudo limine-bootsmith menu backup list
sudo limine-bootsmith menu backup show "$id"
sudo limine-bootsmith menu backup diff "$id"
sudo limine-bootsmith menu backup restore "$id"
```

Alternatively, `sudo limine-bootsmith menu backup restore --previous`
selects the newest verified, published config with different bytes. It skips
staged candidates. Ambiguous order or an unverifiable published candidate
stops selection. After an interrupted switch, inspect the recovery result
before selecting again. Retry with the reported ID because another successful
`--previous` can undo the first restore.

Restore checks the saved config, referenced files and visible firmware
entries. It requires each firmware name to match a unique option and checks
any recorded fingerprint. It preserves the outgoing menu under the
[retention policy](#cleanup) and keeps the installed loader version. It
renews enrollment and signing when required. It never restores an old
executable or rebuilds a kernel. Settings and installed packages stay
unchanged, so a later update can regenerate settings-owned entries.
`maintenance recover --restore-previous` applies only to a pending switch.

## Cleanup

`cleanup` rotates ESP backups under `backups/` in the installation state
directory. If Bootsmith cannot delete an expired file because access is denied
or the file is busy, an otherwise successful update or hook warns and exits
successfully. Explicit `cleanup` reports the same failure with a nonzero exit
code. Volume verification and durability failures remain errors.

By default Bootsmith keeps the active generation and two previous generations. Pins, references from retained menus, or verification problems can
keep additional backups. Use `retention.keep_previous` and
`retention.pinned_backups` to control the history. Set `keep_previous = 0` to
rotate out every unpinned, unused previous generation on ordinary updates.
This setting alone leaves the repair copy and host build store in place.
Ordinary cleanup and updates preserve files referenced by the repair copy.
Storage reports files used only by backups or the repair copy as rollback only.

To delete unused managed files, list every other menu that can reference the
files in `retention.additional_configs` and bind any extra volumes they use.
`--complete-inventory` asserts that this list and the volume bindings are
complete. Bootsmith keeps files whose references or contents it cannot verify.

```sh
limine-bootsmith cleanup --dry-run --details --complete-inventory
```

After reviewing the preview, run `cleanup --complete-inventory` to apply it or
set `retention.complete_inventory = true` to enable file cleanup on updates.

### Start fresh or clear history

Both commands below assume your settings account for **every menu and volume**
that can use the managed files. List other menus in `retention.additional_configs`
and configure their volumes first. Both commands override `keep_previous` for one run.

- `sudo limine-bootsmith cleanup --all` keeps the current menu. Add
  `--dry-run --details` to list eligible files without writing.
- `sudo limine-bootsmith reset --prune` builds a fresh menu from installed kernels
  and settings. **Manual edits to the current menu will be lost. Pruning
  removes the verified repair copy even when the menu is unchanged.**
  Pruning starts only after successful publication. With
  `--dry-run`, the final file list depends on builds that haven't run yet.

Both commands remove all unpinned backups, including the backup of the active
menu and its enrolled EFI binary. The live menu and loader stay in place after
pruning. When no other files remain, Bootsmith deletes `.order.toml` and the
`backups/` directory. Later updates can create new backups.

Both commands also remove unused managed boot files,
the verified `before-repair.conf` copy, obsolete builds for this machine
in `hook.producer_store`, and recognized abandoned staging directories.
If cleanup stops after deleting the repair copy, rerunning `cleanup --all`
removes its leftover `before-repair.digest` receipt when valid and unreferenced.
Bootsmith preserves pinned generations and files used by retained menus.
It leaves settings, loader installation, enrollment, and replacement recovery
files in place. Cleanup reports the logical size of the selected files in bytes.

Bootsmith reserves `.bootsmith-work/<machine-id>/` inside the configured
producer store for disposable builds and staging. Keep the store writable
only by trusted producers. Keep personal files outside the reserved workspace.
Cleanup verifies the ownership marker and requires exclusive access to the
store. It leaves other machines' workspaces and lookalike temporary directories
at the store root alone.

After an interrupted update, a generator may still be running. Wait for it
to exit and retry `cleanup --all` in the same process namespace. If Bootsmith
cannot verify that the generator stopped, it keeps the allocation and reports
the path. If workspace ownership is missing or inconsistent, inspect the
directory and move it aside once idle. The next update initializes a new
workspace. Unmarked initialization leftovers are preserved.

If cleanup fails after a reset, the new menu remains published. Resolve the
reported problem and retry `cleanup --all` with the same settings.

## Try Bootsmith in a local directory

```sh
export LIMINE_BOOTSMITH_OUTPUT_DIR="$PWD/bootsmith-test"
limine-bootsmith reset
limine-bootsmith menu list
limine-bootsmith update --dry-run
```

Bootsmith writes the menu and boot files under `$LIMINE_BOOTSMITH_OUTPUT_DIR/boot`
and the build store under `$LIMINE_BOOTSMITH_OUTPUT_DIR/kernels`. Local output
writes an unenrolled test menu, allows unsigned UKIs, and skips adding entries
discovered from the host.
Put any files referenced by `boot():` paths in the test `boot` directory.
Create that subdirectory first if you want to run `reset --dry-run` before
the first publication. `reset` runs the configured generator and its hooks as
local processes with their usual system inputs. Unset the variable to return to
the installed boot volume. Menu inspection, backups, restore and cleanup
also use the local destination. Installation, hooks and snapshot callbacks
reject local output. An invalid local destination stops the command.

## Configuration

### Limine global options

```toml
[limine]
timeout = 5
wallpaper_style = "centered"
wallpaper = "boot():/themes/background.png"
term_font = "theme/cp437.bin"
```

Bootsmith applies these options on update, rebuild, reset, and Recovery.
When a setting overrides a hand-written line, Bootsmith keeps the original
in a comment and restores it when you remove the setting. Use quoted strings
for Limine values such as `"no"` or `"0.25"`.

A Limine URI such as `boot():/themes/background.png` references a file on the
boot volume. A plain path asks Bootsmith to deploy and track a copy. Relative
paths in settings start beside the settings file. Plain paths passed directly
to `add` or `edit` start in the working directory. Wallpaper can also be an
ordered array. The same file syntax works for `term_font`, `global_dtb`, and
early initrds. Linux can reference an existing early initrd, while UKIs embed
the bytes into the image.

Bootsmith keeps copies in use by retained menus. If a managed source disappears,
it can reuse a verified deployed copy. Without one, missing wallpaper or font
produces a warning and missing required boot files stop publication.

### Additional boot entries

```toml
[assets]
rescue = "/usr/share/boot-images/rescue.efi"

[entries.rescue]
title = "Rescue utilities"
efi = "asset:rescue"

[kernels.linux-lts]
cmdline.append = "loglevel=4"
```

Each `[entries.<id>]` supplies an EFI image or a Linux `kernel` with optional
`initrds`. You can set `cmdline` and narrow the applicable `targets`. The usual
update workflow renders these entries in declaration order. Use `[kernels]`
to customize installed kernels Bootsmith builds. Use a scalar `cmdline` to
replace a kernel command line or `cmdline.append` to extend it.

For UEFI targets, updates inspect firmware boot entries on mounted ESPs for
recognized loaders, including UKIs, shim, and GRUB. They also look for Windows
Boot Manager on mounted ESPs. Bootsmith checks pacman's package inventory to
discover CachyOS Recovery.
