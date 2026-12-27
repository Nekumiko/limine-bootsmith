# Update an installation

Run `sudo limine-bootsmith update` to rebuild installed kernels. For just one
package base, use `sudo limine-bootsmith rebuild linux-lts`, substituting its name.
[Choose generators and fallback images](configuration.md#kernel-and-menu-settings).

## Find the installed loader

Bootsmith can discover the running loader on a direct UEFI boot with Limine
12.11 or a later 12.x release. `BootCurrent` must point to the running Limine
image on the FAT partition reported by Limine, and that ESP must be mounted at
one path. When discovery fails, set `boot`, `loader`, `config`, `targets`, and
`[esp].filesystem_uuid` explicitly. See the
[settings example](../packaging/arch/settings.toml.example) for an explicit binding.
Save settings to `/etc/limine-bootsmith/settings.toml` or pass `--settings FILE`.

```sh
sudo limine-bootsmith update --dry-run
```

The preview reports selected inputs and planned builds without running the
generators or writing the menu. Run `update` to rebuild installed kernels and
merge their entries into the existing menu. It preserves manual entries,
regenerates the section owned by `[entries]`, and refreshes stale file checksums.
Set `kernel_order` or `group_order` under `[menu]` to put specific kernels or
groups first.

## Partial updates and retries

If the menu is missing, `update` builds a fresh one. It can restore a missing
Bootsmith-owned loader and perform a first install on a clean standard ESP.
With an existing menu, Bootsmith publishes successful builds even when another
generator fails for the same kernel. Each generator's normal and fallback images
stay together. A failed build keeps that generator's previous entries in place
when available. The command exits nonzero and
reports `partial` with `--json` when publication completes with failures. A
kernel build failure stops publication of a fresh menu or first install.

Bootsmith checks package ownership and kernel files before planning builds.
If a kernel cannot be inspected, `update` can still rebuild kernels whose
package bases are known to be unique. It preserves uncertain entries, defers
queued removals and exits nonzero for incomplete work. If the unreadable file
is `pkgbase`, any selected kernel could share that identity, so the build
stops. A reset, first installation, fresh menu or snapshot reconciliation
requires a complete inventory.

Check the reported paths and repair the affected kernel packages. Retry the
original command. With `--json`, partial updates and their previews include
the affected paths and known kernel identities under `result.discovery_issues`.
A targeted `rebuild` can proceed independently when its identity is unambiguous.

For a partial build, check which previous entries Bootsmith retained and use
the suggested `rebuild` command for each failed kernel. Retry commands include
the original deployment overrides. If firmware registration is also pending,
run the suggested `install` command after resolving the build errors. JSON
output includes warnings, the generator and retry command in each `result.failures` item and, when
applicable, `result.registration_retry`.

## Kernel removal and defaults

Before pacman removes a kernel, the hook records its package base even if
another kernel has broken metadata. An unresolved requested identity stops
the transaction. When complete inventory confirms the selected managed
kernel was removed, maintenance looks for a visible, verified normal kernel
of the same installation in menu order. All affected targets must agree.
Explicit settings take precedence. If no safe choice remains, Bootsmith
keeps the previous menu and queue. Inspect `menu list` and retry with
`limine-bootsmith update --select-default ENTRY` using an available entry.
Removing queued entries from the menu requires a complete
inventory. If that check fails, both `rebuild` and its preview report partial
completion and the queue stays intact for retry.

## Refresh, rebuild or reset

```sh
sudo limine-bootsmith refresh 'Arch Linux/linux' --dry-run
```

- `refresh` updates file checksums and renews EFI enrollment if needed. Use
  `--role wallpaper` or an entry selector to limit its scope.
  Both `refresh` and `checksums refresh` accept changed external files.
  If a managed payload differs from the inventory, rebuild its kernel or
  redeploy its original manifest. A targeted rebuild can publish a working
  kernel while reporting damage to another entry as a partial update.
- `rebuild` regenerates all installed kernels when no package base is given.
- `reset` replaces the menu with a fresh one. When the menu changes, Bootsmith saves
  the existing config, if present, to `before-repair.conf` in the installation
  state directory. An unchanged menu leaves any earlier repair copy intact
  unless you use `--prune`. Set `default_entry` in `[limine]` to select the new default.

## Deploy a completed build

Use `limine-bootsmith deploy ./linux.toml --settings ./settings.toml` when a
producer has already built the artifacts and supplied a [manifest](manifest.md). This checks
and publishes those inputs without generating kernels. Use `update` for a full
host build. Manual updates and Arch hooks use the same deployment state and
lock, so enabling or removing the hooks requires no mode change.

[All guides](README.md) · [Command reference](commands.md)
