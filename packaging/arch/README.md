# Arch packaging

[Hook installation](../../docs/hooks.md) · [Settings](../../docs/configuration.md) · [CachyOS Recovery](../../docs/cachyos.md)

## Package files

Install the CLI manuals with `DESTDIR="$pkgdir" PREFIX=/usr ./scripts/install-man`
after [building them](../../man/README.md). Include the section 7 hook and recovery
pages in the CLI package so manual installations can consult them.

## Manual hook setup

For a source installation, first [install Limine manually](../../docs/installation.md#manual-installation).
Manual `update` and package hooks share installation state, locking and
publication. Removing the hooks leaves manual updates available. The 95 and
96 hooks use `hook update-menu` to reconcile removals and refresh discovered
entries and the loader. Restoring a missing owned menu requires complete
inventory and a full build. Use `menu list` and `menu backup list` to inspect
the result. Leave `LIMINE_BOOTSMITH_OUTPUT_DIR` unset for package transactions.

The wrapper calls `/usr/bin/limine-bootsmith`. Install the matching CLI there
and the executable wrapper in `/usr/share/libalpm/scripts`. Install
`90-mkinitcpio-install.hook` in `/etc/pacman.d/hooks` and the other three
`.hook` files in `/usr/share/libalpm/hooks`. Copying files alone does not run
the package install script or trigger bootstrap. Avoid overwriting files
owned by installed packages.

When packaging the hooks, include the install script and Recovery callbacks
and declare conflicts with competing deployment providers.

When distributing the packages, include the [MIT license](../../LICENSE)
for Bootsmith and the [GPL-2.0-only license](../../LICENSES/GPL-2.0-only.txt)
and [third-party notices](../../THIRD_PARTY_NOTICES.md) for the adapted
mkinitcpio hook.

## Verifying the hooks package

On a host with user namespaces enabled, run the transaction test from this
directory with the path to your built hooks package.

```sh
./test-transaction /path/to/limine-bootsmith-hooks-0.6.0-1-x86_64.pkg.tar.zst
```

The test runs pacman in a temporary root with a recording CLI and fixture
packages. It checks that the 90 hook runs before Recovery installation and
the 96 hook runs afterward. Bootstrap should run once on first installation
and stay inactive on reinstall.

To verify default settings, compare local output with no settings file and
with an empty one. Both runs should produce the same menu entries and select
the same default. Check the generated menu and preview an update.

Before release, test real FAT publication and power loss, firmware boot
selection, both Secure Boot states, key changes, Windows and Recovery.
Boot each kernel, exercise upgrades and removals, then restore a snapshot
and verify that the restored menu boots.
