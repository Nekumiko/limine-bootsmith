# Limine Bootsmith

Limine Bootsmith checks, edits, and deploys Limine boot configurations.
On Arch Linux, it builds initramfs images with mkinitcpio, Booster, or dracut
and updates the corresponding kernel entries. It also supports unified kernel
images (UKIs) and Secure Boot signing.

## Build

Requires Rust 1.100.1 or later.

```sh
cargo build --release --locked
```

The binary is at `target/release/limine-bootsmith`.

## Inspect and edit a config

```sh
limine-bootsmith check --config ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith list --config ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith show 'Arch Linux/linux' --config ./limine.conf --target UEFI/x86-64/x86-64
```

`check` expands macros and applies static rules for the selected boot target
based on Limine 12.11.3. It checks URI syntax. Verifying file existence and
checksums requires a deployment check, and verifying bootability requires a
boot test. Repeat `--target` for a shared config or use `--syntax-only` for a
target-independent check. In CI, `--warnings-as-errors` makes warnings fail the
check. `--json` returns diagnostics with a schema version.

Use the entry path printed by `list` with `show`. To edit a manual entry,
list it with the same deployment settings used for the edit. Replace `Rescue`
with a manual entry from that menu.

```sh
limine-bootsmith --settings ./settings.toml list
limine-bootsmith --settings ./settings.toml edit 'Rescue' --title 'Rescue Linux' --dry-run
```

## Install Limine

On an x86-64 UEFI system with a GPT EFI System Partition (ESP) mounted at
`/boot`, Bootsmith can deploy the EFI image from the installed Limine
package and build the menu from the installed kernels. Ensure it can read
the kernel command line from `/etc/kernel/cmdline` or `[hook].cmdline` in
your settings.

```sh
sudo limine-bootsmith install --dry-run
sudo limine-bootsmith install
```

The default loader is `/boot/EFI/limine/limine_x64.efi`, with
`limine.conf` alongside it. Bootsmith writes `.limine-bootsmith.installed.toml`
beside the loader so later updates can verify ownership and restore a missing
loader. A fresh install rejects an existing loader, an unowned config, and
directories containing another `.efi` file. To install alongside another Limine,
set `loader` and `config` to a separate directory, such as `/boot/EFI/Bootsmith`.
The CachyOS Recovery rollback callbacks require the default paths.

After publishing the loader and menu, Bootsmith reuses an active firmware entry
already in `BootOrder` if it matches the ESP and loader path and has empty load
options. Otherwise, install `efibootmgr` so Bootsmith can append a matching
entry or create one at the end of the order. If registration fails after the
files are written, fix the reported issue and rerun `install`.

With Secure Boot enabled, Bootsmith enrolls the config hash in the loader and
signs the EFI image. It uses the standard sbctl key pair or the key and
certificate in `[enrollment]`.

## Update an installation

Bootsmith can discover the running loader on a direct UEFI boot with Limine
12.11 or a later 12.x release. `BootCurrent` must point to the running Limine
image on the FAT partition reported by Limine, and that ESP must be mounted at
one path. When discovery fails, set `boot`, `loader`, `config`, `targets`, and
`[esp].filesystem_uuid` explicitly. See the
[settings example](packaging/arch/settings.toml.example) for an explicit binding.
Save settings to `/etc/limine-bootsmith/settings.toml` or pass `--settings FILE`.

```sh
limine-bootsmith update --dry-run
```

The preview reports selected inputs and planned builds without running the
generators or writing the menu. Run `update` to rebuild installed kernels and
merge their entries into the existing menu. It preserves manual entries,
regenerates the section owned by `[entries]`, and refreshes stale file checksums.
Set `[menu].kernel_order` or `[menu].group_order` to put specific kernels or
groups first.

If the menu is missing, `update` builds a fresh one. It can restore a missing
Bootsmith-owned loader and perform a first install on a clean standard ESP.
With an existing menu, a build failure can leave the failed kernel's previous
entries in place while successful builds publish. The command exits nonzero and
reports `partial` with `--json` when publication completes with failures. A
kernel build failure stops publication of a fresh menu or first install.

```sh
limine-bootsmith refresh
limine-bootsmith refresh 'Arch Linux/linux' --dry-run
limine-bootsmith rebuild linux
limine-bootsmith reset --dry-run
```

- `refresh` updates file checksums and renews EFI enrollment if needed. Use
  `--role wallpaper` or an entry selector to limit its scope.
- `rebuild` regenerates all installed kernels when no package base is given.
- `reset` replaces the menu with a fresh one. It saves the existing config, if
  present, to the sibling `limine.conf.before-repair` file, replacing any earlier
  copy at that path. Set `default_entry` in `[limine]` to select the new default.

Use `maintenance recover` to finish a pending on-disk config and loader switch.
Use `maintenance recover --restore-previous` if the pending switch has a usable
previous pair. After recovering the files from an interrupted first install,
rerun `install` to finish firmware registration.

See the [Arch installation guide](packaging/arch/README.md) for pacman hooks and
CachyOS Recovery.

### Cleanup

`cleanup` rotates ESP backups under `.limine-bootsmith-backups` beside the
config. The default retention budget is the active generation and two previous
generations. Pins, references from retained menus, or verification problems can
keep additional backups. Use `retention.keep_previous` and
`retention.pinned_backups` to control the history.

To delete unused managed files, list every other menu that can reference the
files in `retention.additional_configs` and bind any extra volumes they use.
`--complete-inventory` asserts that this list and the volume bindings are
complete. Bootsmith keeps files whose references or contents it cannot verify.

```sh
limine-bootsmith cleanup --dry-run --details --complete-inventory
```

After reviewing the preview, run `cleanup --complete-inventory` to apply it or
set `retention.complete_inventory = true` to enable file cleanup on updates.

### Try Bootsmith in a local directory

```sh
export LIMINE_BOOTSMITH_OUTPUT_DIR="$PWD/bootsmith-test"
limine-bootsmith reset
limine-bootsmith list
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
the installed boot volume.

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

## Libraries

- [limine-config](crates/limine-config) parses and edits configs while preserving comments and formatting.
- [limine-bootsmith-core](crates/limine-bootsmith-core) lets image builders store
  a versioned `entries.toml` and hashed artifacts independently of the installed
  menu. Use `limine-bootsmith deploy MANIFEST --dry-run` to preview how a
  completed manifest will update the bound menu. Deployment verifies the
  artifact digests before publishing. See the
  [manifest example](crates/limine-bootsmith-core/tests/producer.rs#L124-L137).

## License

Bootsmith's original code is available under the [MIT license](LICENSE).
See the [third-party notices](THIRD_PARTY_NOTICES.md) for the mkinitcpio files.
