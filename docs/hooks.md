# Pacman hooks

## Install the hooks

Install [the CLI](../README.md#installation) alone for manual use.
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
record prevents a reset on reinstall. See [Install Limine](installation.md)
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
ESP example in [settings.toml.example](../packaging/arch/settings.toml.example) and include every
firmware/CPU/loader target that uses the config. Both CLI and hook writes take
the same `EFI/Bootsmith/.state/lock` on the boot volume. Use
`sudo limine-bootsmith storage --details` to inspect [managed payloads](storage.md).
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

On first installation the [install script](../packaging/arch/limine-bootsmith-hooks.install)
writes `defer` to `/var/lib/limine-bootsmith/first-install`. The `90` and `95`
hooks defer work to the `96` hook, which starts one build of all kernels.
The [wrapper](../packaging/arch/limine-bootsmith-hook) marks the operation for retry before
starting Bootsmith and clears the marker on success.

## Retry a failed bootstrap

Pacman has already committed the packages if bootstrap fails. Resolve the
diagnostic and retry through the wrapper so it clears the pending marker.

```sh
sudo /usr/share/libalpm/scripts/limine-bootsmith-hook bootstrap
```

Later kernel maintenance also retries a pending bootstrap. Check the boot
path before rebooting.

[Configure builds](configuration.md) · [Manual hook setup](../packaging/arch/README.md) · [CachyOS Recovery](cachyos.md)

[All guides](README.md) · [Command reference](commands.md)
