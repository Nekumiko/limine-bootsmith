# Arch hooks

## Install the hooks

Install [the CLI](../../README.md#getting-started) alone for manual use.
Add `limine-bootsmith-hooks`
to rebuild kernels and update the menu automatically after package changes.

Automatic installation requires x86-64 UEFI and access to firmware variables
at `/sys/firmware/efi/efivars`. If `/sys/firmware/efi` is missing, check the
boot mode before installing the hooks. On a legacy BIOS system, keep your
existing boot management hooks and install only the CLI for menu inspection.

**Installing the hooks puts Bootsmith first in UEFI boot order.** The other
entries keep their relative order. Routine updates respect later changes.
If the firmware keeps another entry first, Bootsmith prints a warning and
a command to change the order. A one-time `BootNext` choice stays in effect.

**The first hooks installation can replace a verified unowned Limine loader
at the standard path and start a fresh menu.** Before switching providers,
keep an independent boot route available and preview the replacement with
`sudo limine-bootsmith install --force --dry-run`. For a clean ESP, use
`sudo limine-bootsmith install --dry-run`. An existing Bootsmith installation
record prevents a reset on reinstall. See [Install Limine](../../docs/guide.md#install-limine)
for prerequisites, firmware registration and Secure Boot.

Disable the previous entry tool's deployment and removal hooks before
enabling this set. Mask the stock mkinitcpio removal hook if its presets own
files referenced by retained configs. Check both tools' installed hooks
under `/usr/share/libalpm/hooks` and any overrides under
`/etc/pacman.d/hooks`.

With Booster, disable the stock Booster image-generation hook for
the kernels Bootsmith manages. With dracut, disable the distribution's
automatic dracut kernel image-generation hooks for those kernels.
Keep the generator configuration and packages installed. Files from
kernel or generator packages, firmware, and microcode trigger
the same Bootsmith entry update. Check your installed libalpm hooks
before switching ownership.

The hooks read the default settings file at
`/etc/limine-bootsmith/settings.toml`. Install any overrides there before
enabling them. For layouts that require explicit bindings, use the commented
ESP example in [settings.toml.example](settings.toml.example) and include every
firmware/CPU/loader target that uses the config. Both CLI and hook writes take
the same `EFI/Bootsmith/.state/lock` on the boot volume. Use
`sudo limine-bootsmith storage --details` to inspect [managed payloads](../../docs/guide.md#boot-storage).
Generator output is
labeled with the generator, kernel, and build variant.

## How pacman updates work

The `90` hook replaces mkinitcpio's install hook. A kernel image upgrade
rebuilds the affected kernel. Shared dependency changes can rebuild all
installed kernels. Before removal, the `60` hook records kernel ownership
without building or signing. The `95` hook reconciles the menu afterward.
The `96` hook refreshes Limine and Recovery entries after their package hooks.

The 60, 90 and 96 hooks receive package or path targets on stdin. Empty
target input during ordinary maintenance indicates a delivery failure.
Failed pre-transaction capture stops removal. After a post-transaction
failure the packages may already have changed. Check the package inventory,
resolve the reported error and run `sudo limine-bootsmith update` before
rebooting. The 95 hook requires no input. Menu reconciliation alone does
not rebuild kernels missed by a previous transaction. A truncated stream
that still contains valid targets may be indistinguishable from a complete
list, so use a full update after suspected delivery problems.

On first installation the [install script](limine-bootsmith-hooks.install)
writes `defer` to `/var/lib/limine-bootsmith/first-install`. The `90` and `95`
hooks defer work to the `96` hook, which starts one build of all kernels.
The [wrapper](limine-bootsmith-hook) marks the operation for retry before
starting Bootsmith and clears the marker on success.

### Retry a failed bootstrap

Pacman has already committed the packages if bootstrap fails. Resolve the
diagnostic and retry through the wrapper so it clears the pending marker.

```sh
sudo /usr/share/libalpm/scripts/limine-bootsmith-hook bootstrap
```

Later kernel maintenance also retries a pending bootstrap. Check the boot
path before rebooting.

## Manual hook setup

For a source installation, first [install Limine manually](../../docs/guide.md#manual-installation).
Manual `update` and package hooks share installation state, locking and
publication. Removing the hooks leaves manual updates available. The 95 and
96 hooks use `hook update-menu` to reconcile removals and refresh discovered
entries and the loader. Restoring a missing owned menu requires complete
inventory and a full build. Use `menu list` and `menu backup list` to inspect
the result. Leave `LIMINE_BOOTSMITH_OUTPUT_DIR` unset for package transactions.

The wrapper calls `/usr/bin/limine-bootsmith`. Install the matching CLI there
and the executable wrapper in `/usr/share/libalpm/scripts`. Install
`90-mkinitcpio-install.hook` in `/etc/pacman.d/hooks` and the other three
`.hook` files in `/usr/share/libalpm/hooks`. Copying files alone does not run
the package install script or trigger bootstrap. Avoid overwriting files
owned by installed packages.

When packaging the hooks, include the install script and Recovery callbacks
and declare conflicts with competing deployment providers.

## Kernel and menu settings

By default the CLI and hooks build each installed kernel with every supported
executable on `PATH`, in the order mkinitcpio, Booster, dracut. Each generator
gets its own menu entry. At least one generator is required for a build.
Menu-only operations can run without one.

In `/etc/limine-bootsmith/settings.toml`, set `hook.generator` to a name or
an ordered list of distinct names. A kernel's `generator` replaces the global
selection for that package base. The CLI flag `--generator` overrides both
settings for that run. The following example builds linux-lts with Booster
alone and other kernels with dracut and mkinitcpio.

```toml
[hook]
generator = ["dracut", "mkinitcpio"]
fallback = ["linux-lts"]

[kernels.linux-lts]
generator = "booster"
cmdline.append = "quiet"
```

Set `fallback = true` for every kernel, `false` for none (the default), or
list the package bases that need fallback images. Generator-specific command
line rules such as `[kernels.linux.generators.dracut]` customize a build
without enabling it. Set `config` in `[hook.mkinitcpio]`, `[hook.booster]`
or `[hook.dracut]` to pass a configuration file to that generator.

Use `menu.kernel_order = ["linux-lts", "linux"]` to prioritize package bases.
For glob matching against full kernel IDs, use
`menu.kernel_order = { patterns = ["linux-lts.*", "*"] }`.

To adopt uniquely matching legacy groups and entries in an existing menu,
run `sudo limine-bootsmith update --reuse-matching-entries`. If it reports ambiguous matches, resolve
them before retrying. `--dry-run` previews the build inputs. Bootsmith matches
the rebuilt kernel entries to the old menu when applying the update.

The host kernel store holds completed `entries.toml` manifests and their
artifacts for replay with `deploy`. Set `hook.producer_store` to move it from
`/var/lib/limine-bootsmith/kernels`. ESP backup rotation and artifact cleanup
use the separate [retention policy](../../docs/guide.md#cleanup).

Set `hook.cmdline` to override `/etc/kernel/cmdline`. Bootsmith removes
`initrd=` arguments from the command line and uses their unique paths after
`hook.early_initrds` and before the generated initramfs. UKIs embed the early
images in that order. A `[hook.uki]` table requires UEFI targets with the same
CPU and EFI loader architectures. By default UKIs inherit the shared
command line. To require a specific file, set `hook.uki.cmdline = true`
for `/etc/kernel/cmdline` or supply a file path. Relative paths resolve from
the settings directory. Omit the UKI setting or set it to `false` to use
the shared source, including any `hook.cmdline` override.

## CachyOS Recovery

Keep the CachyOS Recovery package hook in place so it installs and signs
the UKI and its adjacent root add-on. Keep `limine-entry-tool` off
Bootsmith-managed installations so the package hook skips its own Limine
menu registration.
The `95-recovery-install.hook` runs before Bootsmith's `96` refresh.
Bootsmith references the bundle on the installer's ESP from the configured
OS group, after its kernels. An existing direct chainload of the package
image satisfies Recovery discovery. Confirmed Recovery images are excluded
from automatic Other operating systems discovery.

A restored Limine config can refer to recovery files from a later package
version. Bootsmith reports changed or missing bundle files when checking a
config for restore.

### CachyOS Recovery snapshot rollback

The Recovery UKI calls two compatibility scripts inside the snapshot
chroot. Once Bootsmith owns the menu, install
[`limine-update`](limine-update) as `/usr/bin/limine-update` and
[`limine-mkinitcpio-install`](limine-mkinitcpio-install) as
`/usr/share/libalpm/scripts/limine-mkinitcpio-install`, both executable.
These paths are also owned by `limine-initramfs` when that package is
installed. Transfer ownership before installing the Bootsmith scripts.
Keep the independent Recovery EFI entry and take a new snapshot that
includes the Bootsmith binary, scripts, settings, and signing setup.
Existing snapshots keep their own callbacks.

The scripts require the x86-64 Limine installation at
`/boot/EFI/limine/limine_x64.efi` with a sibling `limine.conf` and a FAT
`/boot` in the snapshot's fstab. `limine-mkinitcpio-install` validates the
requested snapshot kernel. `limine-update` tries the current menu, then
verified backups, then a fresh menu. It rebuilds the snapshot kernels and
publishes the resulting config and loader to Recovery's staging overlay.
Bootsmith removes managed kernel entries absent from the snapshot and picks
a verified rebuilt kernel if the configured default is unavailable, including
when its required files or firmware entry are missing. Recovery skips
unavailable entries from `[entries]` and reports them. Provide the kernel
command line in the snapshot's settings or its `/etc/kernel/cmdline`.
For a standard installation Bootsmith also stores the successful baseline
in `/etc/limine-bootsmith/cmdline-MACHINEID`. Recovery accepts that file only
on the snapshot filesystem. Take a new snapshot after deployment.
Bootsmith checks the live Secure Boot state for snapshot UKIs and refreshes
the managed EFI fallback when enabled. If fallback maintenance is disabled,
the callback reports that the existing fallback may still refer to kernels
absent from the restored snapshot. Keep the independent Recovery image available.

The callbacks verify that the FAT mount beneath the overlay matches
the snapshot's fstab and any configured ESP identity. Bootsmith checks
free space on that mount against the staged files and the configured reserve
in `retention.minimum_free_bytes` before approving copy-back. CachyOS Recovery
switches the Btrfs root and copies those files to the real ESP. A failure during
that copy requires
recovery using the independent EFI entry. Exercise a full rollback on a
disposable installation before relying on it.

On a test installation, run the rebuild hook directly by passing an installed
kernel path on stdin. Replace `VERSION` with its module directory name. This
rebuilds the kernel's boot images and updates the bound menu.

```sh
printf '%s\n' 'usr/lib/modules/VERSION/vmlinuz' |
    sudo /usr/share/libalpm/scripts/limine-bootsmith-hook rebuild
```

See the [deployment and recovery commands](../../docs/guide.md#update-an-installation).

When distributing the packages, include the [MIT license](../../LICENSE)
for Bootsmith and the [GPL-2.0-only license](../../LICENSES/GPL-2.0-only.txt)
and [third-party notices](../../THIRD_PARTY_NOTICES.md) for the adapted
mkinitcpio hook.

## Verifying the hooks package

On a host with user namespaces enabled, run the transaction test from this
directory with the path to your built hooks package.

```sh
./test-transaction /path/to/limine-bootsmith-hooks-0.4.0-1-x86_64.pkg.tar.zst
```

The test runs pacman in a temporary root with a recording CLI and fixture
packages. It checks that the 90 hook runs before Recovery installation and
the 96 hook runs afterward. Bootstrap should run once on first installation
and stay inactive on reinstall.

To verify default settings, compare local output with no settings file and
with an empty one. Both runs should produce the same menu entries and select
the same default. Check the generated menu and preview an update.

Before release, test real FAT publication and power loss, firmware boot
selection, both Secure Boot states, key changes, Windows and Recovery.
Boot each kernel, exercise upgrades and removals, then restore a snapshot
and verify that the restored menu boots.
