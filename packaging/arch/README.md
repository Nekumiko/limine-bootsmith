# Arch hooks

Hook installation is opt-in. Install `limine-bootsmith` in `/usr/bin`
and the executable [hook wrapper](limine-bootsmith-hook) in
`/usr/share/libalpm/scripts`. After verifying the
deployment on a disposable installation, install the `.hook` files in
`/etc/pacman.d/hooks`. The shipped `90-mkinitcpio-install.hook` replaces
mkinitcpio's install hook and preserves the mkinitcpio 42.2 kernel, shared
dependency, and package triggers. Kernel image upgrades rebuild the
affected kernel. Changes to shared initcpio hooks, firmware, and other
shared dependencies rebuild all installed kernels, including on removal.
The removal hooks capture kernel ownership before the package
transaction and update entries against the installed inventory afterward.
The `96` hook updates Limine and its recovery entries after the loader and
recovery package hooks have finished. When installing the Bootsmith packages,
it can also deploy Limine from the packaged EFI image if the loader is
missing and the ESP and kernel inputs are available. See
[Install Limine](../../README.md#install-limine) for the default paths,
firmware registration, and Secure Boot requirements.

Disable the previous entry tool's deployment and removal hooks before
enabling this set. Mask the stock mkinitcpio removal hook if its presets own
files referenced by retained configs. Check both tools' installed hooks
under `/usr/share/libalpm/hooks` and any overrides under
`/etc/pacman.d/hooks`.

Run `limine-bootsmith update --reuse-matching-entries` to adopt uniquely
matching legacy groups and entries. If it reports ambiguous matches, resolve
them before retrying. `--dry-run` previews the build inputs. Bootsmith matches
the rebuilt kernel entries to the old menu when applying the update.
If the existing managed kernel entries lack generator metadata, set
`hook.legacy_generator` to the generator that built them, such as `mkinitcpio`.

With Booster, disable the stock Booster image-generation hook for
the kernels Bootsmith manages. With dracut, disable the distribution's
automatic dracut kernel image-generation hooks for those kernels.
Keep the generator configuration and packages installed. Files from
kernel or generator packages, firmware, and microcode trigger
the same Bootsmith entry update. Check your installed libalpm hooks
before switching ownership.

Run `limine-bootsmith update --dry-run` to check the ESP, loader, config, and
planned generator invocations. The hooks read the default settings file at
`/etc/limine-bootsmith/settings.toml`. Install any overrides there before
enabling them. For layouts that require explicit bindings, use the commented
ESP example in [settings.toml.example](settings.toml.example) and include every
firmware/CPU/loader target that uses the config. Both CLI and hook writes take
the same `.limine-bootsmith.lock` in the boot volume root. Generator output is
labeled with the generator, kernel, and build variant.

The host kernel store holds completed `entries.toml` manifests and their
artifacts for replay with `deploy`. Set `hook.producer_store` to move it from
`/var/lib/limine-bootsmith/kernels`. ESP backup rotation and artifact cleanup
use the separate [retention policy](../../README.md#cleanup).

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
    /usr/share/libalpm/scripts/limine-bootsmith-hook rebuild
```

See the [deployment and recovery commands](../../README.md#update-an-installation).

When distributing the packages, include the [MIT license](../../LICENSE)
for Bootsmith and the [GPL-2.0-only license](../../LICENSES/GPL-2.0-only.txt)
and [third-party notices](../../THIRD_PARTY_NOTICES.md) for the adapted
mkinitcpio hook.
