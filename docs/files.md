# Files and directories

These paths describe the standard installation. Check the [volume settings](settings.md#boot-volume)
before assuming another mounted layout uses the same paths.

| Path | Purpose |
| --- | --- |
| `/etc/limine-bootsmith/settings.toml` | Optional CLI and hook settings |
| `/etc/kernel/cmdline` | Shared kernel arguments |
| `/usr/lib/modules` | Installed kernel releases |
| `/var/lib/limine-bootsmith/kernels` | Producer artifacts, staging and manifests |
| `/var/lib/limine-bootsmith/first-install` | Pending hook bootstrap marker |
| `/boot/EFI/limine/limine_x64.efi` | Primary loader |
| `/boot/EFI/limine/limine.conf` | Menu alongside the loader |
| `/boot/EFI/BOOT/BOOTX64.EFI` | Firmware fallback when managed |
| `/boot/EFI/Bootsmith/.state/` | Installation records and recovery data |
| `/usr/share/libalpm/hooks/` | Packaged transaction hooks |
| `/etc/pacman.d/hooks/` | Local pacman hooks and overrides |

The state directory includes `installation.toml`, retained `backups/`,
saved `replacements/` and, after a menu replacement, a possible
`before-repair.conf`. Use [storage inspection](storage.md) and
[backup commands](backups.md) to check dependencies before cleanup.

[All guides](README.md) · [Recovery](recovery.md)
