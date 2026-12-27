# Bootsmith user guide

[Project home](../README.md) · [Command reference](commands.md) · [Settings](settings.md) · [Recovery](recovery.md)

## First steps

- [Try the CLI without root](trying.md) using a sample configuration.
- [Install Limine](installation.md) and check firmware registration.
- [Switch from another installation](switching.md) or keep a separate loader.
- [Prepare signing keys and tools](secure-boot.md) for Secure Boot.
- [Enable automatic updates](hooks.md) after pacman transactions.

## Day-to-day use

- [Update kernels and retry individual builds](kernels.md)
- [Choose generators, set kernel arguments and add entries](configuration.md)
- [Inspect, edit and format installed menus or standalone files](menu.md)
- [Understand which fields a rebuild replaces](menu.md#managed-menu-entries)
- [Compare and restore saved menus](backups.md)
- [Inspect boot partition usage and clean up old files](storage.md)
- [Use CachyOS Recovery and snapshot rollback](cachyos.md)

## Troubleshooting

Start with [recovery by symptom](recovery.md). For a failed initial hooks
installation, [retry the bootstrap](hooks.md#retry-a-failed-bootstrap).
If discovery fails, [bind the ESP explicitly](settings.md#boot-volume).

## Reference and development

- [CLI, manual pages, exit codes and JSON output](commands.md)
- [Settings and defaults](settings.md) · [Example TOML](../packaging/arch/settings.toml.example)
- [Files and directories](files.md) · [Build manifest format](manifest.md)
- [limine-config Rust API](../crates/limine-config/README.md)
- [Build, test and contribute](../CONTRIBUTING.md) · [CLI design guidelines](cli-ux.md)
