# Install Limine

Already using Limine? [Read the switching guide](switching.md) before installing hooks or replacing a loader.

On an x86-64 UEFI system with a GPT EFI System Partition (ESP) mounted at
`/boot`, Bootsmith can deploy the EFI image from the installed Limine
package and build a five-second menu from the installed kernels. Missing
settings and empty TOML both select automatic defaults. Set `hook.cmdline`
or supply `/etc/kernel/cmdline` for offline installs. A live install can
derive arguments from a normal boot when the root device matches the mount.
The first deployment selects a normal kernel entry and builds every installed
kernel. Extra fallback initramfs images and UKI builds are opt-in.

## Manual installation

Install the [Bootsmith CLI](../README.md#installation), the Limine package
and an initramfs generator (mkinitcpio, Booster or dracut). Have `efibootmgr`
available to create or prioritize a firmware entry. With
Secure Boot enabled, prepare the [signing tools and keys](secure-boot.md) first.
You can manage this installation manually without the hooks package.

For a new installation, run the following commands. The preview is optional.

```sh
sudo limine-bootsmith install --dry-run
```

To install the loader and put it first in UEFI boot order, run

```sh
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

## Firmware registration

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
[bootstrap retry](hooks.md#retry-a-failed-bootstrap).

[All guides](README.md) · [Command reference](commands.md)
