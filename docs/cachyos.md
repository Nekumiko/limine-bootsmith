# CachyOS Recovery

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

## CachyOS Recovery snapshot rollback

The Recovery UKI calls two compatibility scripts inside the snapshot
chroot. Once Bootsmith owns the menu, install
[`limine-update`](../packaging/arch/limine-update) as `/usr/bin/limine-update` and
[`limine-mkinitcpio-install`](../packaging/arch/limine-mkinitcpio-install) as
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

See the [deployment and recovery commands](kernels.md).

[All guides](README.md) · [Command reference](commands.md)
