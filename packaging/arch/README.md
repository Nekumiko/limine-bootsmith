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
the same `.limine-bootsmith.lock` in the boot volume root. Generator output is
labeled with the generator, kernel, and build variant.

## How pacman updates work

The `90` hook replaces mkinitcpio's install hook. A kernel image upgrade
rebuilds the affected kernel. Shared dependency changes can rebuild all
installed kernels. Before removal, the `60` hook records kernel ownership
without building or signing. The `95` hook reconciles the menu afterward.
The `96` hook refreshes Limine and Recovery entries after their package hooks.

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
The wrapper calls `/usr/bin/limine-bootsmith`. Install the matching CLI there
and the executable wrapper in `/usr/share/libalpm/scripts`. Install
`90-mkinitcpio-install.hook` in `/etc/pacman.d/hooks` and the other three
`.hook` files in `/usr/share/libalpm/hooks`. Copying files alone does not run
the package install script or trigger bootstrap. Avoid overwriting files
owned by installed packages.

When packaging the hooks, include the install script and Recovery callbacks
and declare conflicts with competing deployment providers.

## Kernel and menu settings

To adopt uniquely matching legacy groups and entries in an existing menu,
run `sudo limine-bootsmith update --reuse-matching-entries`. If it reports ambiguous matches, resolve
them before retrying. `--dry-run` previews the build inputs. Bootsmith matches
the rebuilt kernel entries to the old menu when applying the update.
If the existing managed kernel entries lack generator metadata, set
`hook.legacy_generator` to the generator that built them, such as `mkinitcpio`.

The host kernel store holds completed `entries.toml` manifests and their
artifacts for replay with `deploy`. Set `hook.producer_store` to move it from
`/var/lib/limine-bootsmith/kernels`. ESP backup rotation and artifact cleanup
use the separate [retention policy](../../docs/guide.md#cleanup).

Set `hook.cmdline` to override `/etc/kernel/cmdline`. Bootsmith removes
`initrd=` arguments from the command line and uses their unique paths after
`hook.early_initrds` and before the generated initramfs. UKIs embed the early
images in that order. A `[hook.uki]` table requires UEFI targets with the same
CPU and EFI loader architectures. Choose one command-line source from
`system_cmdline`, `cmdline_file`, or `hook.cmdline`.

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

## Verification on 2026-12-14

To test an externally built hooks package, run
`./test-transaction /path/to/limine-bootsmith-hooks-0.2.1-1-x86_64.pkg.tar.zst`
from this directory on a host with user namespaces enabled. This test uses
pacman inside a temporary root with a recording CLI and fixture packages.
The combined transaction ran the 90 hook, Recovery installation and the 96
hook in order. It called bootstrap once and did not repeat it on reinstall.

The host had pacman 7.1.0.r9.g54d9411-6, Limine 12.11.3-1,
mkinitcpio 42.2-1, Booster 0.13-1, systemd-ukify 262.2-1,
sbsigntools 0.9.5-5.1 and cachyos-recovery 2026.11.29-1.
Formatting, strict workspace Clippy and 203 workspace tests passed. Six tests
were ignored by default. Separate runs passed the covering mount test, signed
Limine digest test and real mkinitcpio and Booster UKI signing test.
Booster could not read the host crypttab during the disposable test.

Local output with absent settings and with empty settings produced identical
entry lists for three installed kernels. The selected default was
`CachyOS/linux-cachyos`, followed in menu order by the LTS and custom kernels.
Semantic checks reported zero warnings and errors. Update previews succeeded.
Failure injection tested finish and restore at every observed switch step in
a temporary directory.

No VM firmware was available. Before release, test real FAT publication and
power loss, firmware boot selection, both Secure Boot states, key changes,
Windows and Recovery, booting each kernel and restoring a snapshot. Exercise
kernel upgrades and removals and verify booting the restored legacy menu.
