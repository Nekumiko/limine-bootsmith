<div align="center">

<h1><img src="docs/assets/bootsmith.svg" width="48" height="48" align="absmiddle" alt="">&nbsp;Limine Bootsmith</h1>

Build initramfs images and keep the [Limine](https://limine-bootloader.org/) boot menu in sync with installed kernels on Arch Linux and CachyOS.

[Installation](#installation) · [User guide](docs/README.md) · [Settings](docs/settings.md) · [Manual pages](docs/commands.md) · [Recovery](docs/recovery.md)

</div>

Bootsmith works with mkinitcpio, Booster and dracut. Run it yourself or let
pacman hooks update the menu when packages change.

Routine updates preserve manual entries and valid defaults. If a build fails
on an existing installation, Bootsmith publishes successful builds and keeps
the previous entries for the failed build when available. It reports what
failed and which command to retry.

## Installation

Install [limine-bootsmith](https://aur.archlinux.org/packages/limine-bootsmith)
from the AUR for manual use, or [build from source](CONTRIBUTING.md).
The CLI alone can inspect a menu without an initramfs generator.

**Installing [limine-bootsmith-hooks](https://aur.archlinux.org/packages/limine-bootsmith-hooks)
can immediately replace the loader at the standard path, start a fresh menu
and put Bootsmith first in UEFI boot order.** Read the
[hook instructions](docs/hooks.md) before installing that package.

- [Install Limine on a new system](docs/installation.md) with x86-64 UEFI and a GPT EFI System Partition mounted at `/boot`.
- [Switch from another Limine setup](docs/switching.md) and check what happens to existing entries and snapshots.
- [Prepare Secure Boot signing](docs/secure-boot.md) before deploying an enrolled loader.

## Inspect a menu

Both commands are read-only.

```sh
sudo limine-bootsmith menu list
sudo limine-bootsmith menu check --verify
```

The second command checks the menu and compares local files with recorded
checksums where available. A boot test is still necessary to confirm the
kernel starts.

Here is the output for a menu with two kernels and a manual rescue entry.
The last column gives the path to use with `menu show`.

```text
Default  Arch Linux/linux (resolved)
Arch Linux  [directory]  Arch Linux
  linux  [linux]  Arch Linux/linux
  linux-lts  [linux]  Arch Linux/linux-lts
Rescue  [efi]  Rescue
```

[Try this menu without root](docs/trying.md) or
[inspect your own configuration](docs/menu.md).

## Update a Bootsmith installation

```sh
sudo limine-bootsmith update
```

Add `--dry-run` to see the selected inputs without building or writing.
On a clean standard ESP, `update` can also install Limine for the first time.
To rebuild one kernel, use its package base, for example
`sudo limine-bootsmith rebuild linux-lts`.

## Configuration

By default, Bootsmith builds a separate entry for each supported generator
on `PATH`. To use only mkinitcpio and set a ten-second timeout, create
`/etc/limine-bootsmith/settings.toml` with these overrides and run `update`.

```toml
[hook]
generator = "mkinitcpio"

[limine]
timeout = 10
```

See the [configuration guide](docs/configuration.md), [settings reference](docs/settings.md)
and [annotated settings file](packaging/arch/settings.toml.example).

## Documentation

| Task | Guide |
| --- | --- |
| Choose generators, build fallback images or UKIs | [Kernel builds](docs/kernels.md) |
| Edit entries, select a default or format a file | [Menu management](docs/menu.md) |
| Compare saved menus or restore a backup | [Menu backups](docs/backups.md) |
| Find out what uses space on the ESP | [Storage and cleanup](docs/storage.md) |
| Retry a failed update or interrupted installation | [Recovery](docs/recovery.md) |
| Set up snapshot rollback callbacks | [CachyOS Recovery](docs/cachyos.md) |
| Automate checks and handle partial updates | [CLI and JSON output](docs/commands.md) |

[All guides](docs/README.md) · [Rust library for Limine configs](crates/limine-config/README.md) · [Development](CONTRIBUTING.md)

## License

[MIT](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
