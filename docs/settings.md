# Bootsmith settings

The CLI and pacman hooks share `/etc/limine-bootsmith/settings.toml`.
An absent default file and an empty file both enable automatic defaults.
With `--settings FILE`, the file must exist. Write top-level keys before
the first TOML table. Relative file references in settings start beside
the file. Command-line overrides apply to the current invocation.

## Boot volume

Bootsmith looks for an installation record, firmware evidence and the
standard layout. If automatic discovery cannot identify the intended
installation, supply an explicit binding. Use the actual mounted partition
and identifiers from your machine. Check them with `lsblk -f` and
`lsblk -o NAME,PARTUUID,PARTN,MOUNTPOINTS`.

`boot`, `loader` and `config` are the ESP mount point, EFI executable and
menu paths. The standard installation uses `/boot`,
`/boot/EFI/limine/limine_x64.efi` and its sibling `limine.conf`.
`loader_source` overrides the packaged loader used for installation.
`efi_fallback` controls the fallback loader. Automatic installation can
manage an existing owned fallback or use a free fallback location.

`targets` lists every firmware/CPU/loader combination reading this menu,
for example `["UEFI/x86-64/x86-64"]`. Set `primary_target` to a member of
the list to override the first target in the normalized scope.

`partition` is the ESP partition number. Set `filesystem_uuid` in `[esp]`
to the FAT UUID and optionally `partition_uuid` to the GPT partition UUID.
Top-level `volume_guids` and `volume_label` supply aliases for the boot volume.

Each `[[volumes]]` table binds another mounted `root` and `partition` to
a Limine `drive` (default 1). Set `optical = true` for optical media.
Supply `guids` as a list and `label` as a string for aliases used in URIs.

## Kernel builds

The `[hook]` table also controls manual builds. Set `generator` to one name
or an ordered list of distinct names. By default every available generator
runs in this order: mkinitcpio, booster, dracut. A kernel's `generator`
overrides the global selection. The CLI option `--generator` overrides both.

```toml
[hook]
generator = ["mkinitcpio", "dracut"]
jobs = 2
fallback = ["linux-lts"]

[kernels.linux-lts]
generator = "mkinitcpio"
cmdline.append = "loglevel=4"
```

`jobs` is a positive concurrency ceiling. The default uses available
parallelism, subject to resource checks. `fallback` accepts true for all
kernels, false for none (default), or a list of package bases.

`machine` overrides the machine identity. `group` sets the menu directory
title, normally derived from the OS name. `modules` defaults to
`/usr/lib/modules`. `producer_store` defaults to
`/var/lib/limine-bootsmith/kernels`. Reserve that directory for Bootsmith.

`cmdline` supplies shared kernel arguments in place of `/etc/kernel/cmdline`.
For a live install Bootsmith can derive arguments from the running system
when the root device matches. Supply explicit arguments for offline installs.
`microcode` selects a microcode image. `early_initrds` lists files in load
order before images extracted from `initrd=` arguments and the generated image.

Under `[kernels.PACKAGE]`, a string `cmdline` replaces the arguments and
`cmdline.append` extends an existing line. Rules apply in order from the
package to `generators.NAME`, then `variants.normal` or `variants.fallback`,
then the generator's own variant. These rules do not enable a generator.

Set `config` in `[hook.mkinitcpio]`, `[hook.booster]` or `[hook.dracut]`
to pass a configuration path to that generator. Dracut also accepts
`native_uki` to select native UKI generation.

## Unified kernel images

Adding `[hook.uki]` enables UKIs for compatible UEFI targets sharing CPU
and loader architectures. Omit its `cmdline` or set it to false to inherit
shared arguments. True requires `/etc/kernel/cmdline`. A path requires that
file instead. Optional paths are `os_release`, `splash`, `stub` and
`ukify_config` for the OS metadata, splash image, EFI stub and ukify settings.

## Signing

`[enrollment]` selects the loader `binary`, pristine `unsigned_image` and
signing credentials. Keep the loader beside the menu. Supply both `key`
and `certificate` or use the standard sbctl pair under
`/var/lib/sbctl/keys/db/` (`db.key` and `db.pem`). Secure Boot detection
can require enrollment even when the table is absent.

`[efi_loader_signing]` provides a loader signing key and certificate.
`[uki_signing]` supplies a separate `key` and `certificate` for UKIs.
UKIs otherwise use the enrollment signer when configured. Firmware trust
must already be established.

## Menu and assets

Top-level `discover_os` and `discover_recovery` default to true. Disable
them separately to skip other operating systems or CachyOS Recovery.

`[menu]` accepts `kernel_order` as a list of package bases or a table with
`patterns` matching full kernel IDs. `group_order` lists group titles.
`profile` selects an ordering preset from `arch`, `cachyos-desktop` and
`cachyos-handheld`.

`[limine]` overrides global menu options such as `timeout` (five seconds
on a new installation), `default_entry`, `wallpaper`, `wallpaper_style`,
`term_font` and `global_dtb`. Quote textual values such as "no".
Integer values are written in decimal and booleans become yes or no.
Wallpaper also accepts an ordered nonempty list of sources. Keep entry
options such as `protocol` and `cmdline` out of this table.
Removing an override restores the displaced line.

`[assets]` maps names to host paths or Limine URIs. Refer to a name as
`asset:NAME`. A host path requests a managed copy. A URI such as
`boot():/rescue.efi` points to an existing file on a boot volume.

Each `[entries.ID]` declares a menu entry with an optional `title`, either
`kernel` or `efi`, optional Linux `initrds`, optional `cmdline` and an
optional `targets` list. Entries follow declaration order.

## Retention

In `[retention]`, `keep_previous` counts previous generations (default 2).
Zero removes the unpinned history allowance. `minimum_free_bytes` reserves
additional space beyond peak staging needs (default 67108864).
`pinned_backups` lists backup paths to retain.

`additional_configs` lists other menus that may reference managed files.
Set `complete_inventory = true` only when these menus and their volume
bindings account for every consumer. This enables unused artifact cleanup
on updates. By default Bootsmith rotates backups without this assertion.

[All guides](README.md) · [Configuration examples](configuration.md) · [Annotated settings](../packaging/arch/settings.toml.example)
