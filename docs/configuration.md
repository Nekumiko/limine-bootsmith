# Configure Bootsmith

Set overrides in `/etc/limine-bootsmith/settings.toml`. See the [settings reference](settings.md) and [annotated example](../packaging/arch/settings.toml.example).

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
use the separate [retention policy](storage.md#cleanup).

Set `hook.cmdline` to override `/etc/kernel/cmdline`. Bootsmith removes
`initrd=` arguments from the command line and uses their unique paths after
`hook.early_initrds` and before the generated initramfs. UKIs embed the early
images in that order. A `[hook.uki]` table requires UEFI targets with the same
CPU and EFI loader architectures. By default UKIs inherit the shared
command line. To require a specific file, set `hook.uki.cmdline = true`
for `/etc/kernel/cmdline` or supply a file path. Relative paths resolve from
the settings directory. Omit the UKI setting or set it to `false` to use
the shared source, including any `hook.cmdline` override.

## Limine global options

```toml
[limine]
timeout = 5
wallpaper_style = "centered"
wallpaper = "boot():/themes/background.png"
term_font = "theme/cp437.bin"
```

Bootsmith applies these options on update, rebuild, reset, and Recovery.
When a setting overrides a hand-written line, Bootsmith keeps the original
in a comment and restores it when you remove the setting. Use quoted strings
for Limine values such as `"no"` or `"0.25"`.

A Limine URI such as `boot():/themes/background.png` references a file on the
boot volume. A plain path asks Bootsmith to deploy and track a copy. Relative
paths in settings start beside the settings file. Plain paths passed directly
to `add` or `edit` start in the working directory. Wallpaper can also be an
ordered array. The same file syntax works for `term_font`, `global_dtb`, and
early initrds. Linux can reference an existing early initrd, while UKIs embed
the bytes into the image.

Bootsmith keeps copies in use by retained menus. If a managed source disappears,
it can reuse a verified deployed copy. Without one, missing wallpaper or font
produces a warning and missing required boot files stop publication.

## Additional boot entries

```toml
[assets]
rescue = "/usr/share/boot-images/rescue.efi"

[entries.rescue]
title = "Rescue utilities"
efi = "asset:rescue"

[kernels.linux-lts]
cmdline.append = "loglevel=4"
```

Each `[entries.<id>]` supplies an EFI image or a Linux `kernel` with optional
`initrds`. You can set `cmdline` and narrow the applicable `targets`. The usual
update workflow renders these entries in declaration order. Use `[kernels]`
to customize installed kernels Bootsmith builds. Use a scalar `cmdline` to
replace a kernel command line or `cmdline.append` to extend it.

For UEFI targets, updates inspect firmware boot entries on mounted ESPs for
recognized loaders, including UKIs, shim, and GRUB. They also look for Windows
Boot Manager on mounted ESPs. Bootsmith checks pacman's package inventory to
discover CachyOS Recovery. Set `discover_os = false` or `discover_recovery = false`
at the top of the file to disable the corresponding scan.

[All guides](README.md) · [Command reference](commands.md)
