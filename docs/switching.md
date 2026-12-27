# Switch from another Limine installation

Read the [installation requirements](installation.md) and [signing requirements](secure-boot.md) first.

Keep an independent boot route available. Before enabling Bootsmith,
[identify and disable conflicting hooks](hooks.md#install-the-hooks).
For a separate installation, [choose a different loader directory](installation.md#manual-installation).

## What changes

Replacing an enrolled loader requires an independent signed fallback with
the same loader bytes and matching config. A free fallback location can
receive a managed copy. An occupied shared fallback
stays untouched. Check the firmware boot order before rebooting.

The sibling menu shadows `/boot/limine.conf` for the primary loader. Legacy
titles, defaults, themes, kernel files and `limine_history` stay with the
original installation. Snapshot sync targeting the root menu will not update
the sibling menu. Coordinated snapshot menu publication and re-enrollment
are separate work. Subsequent updates preserve manual Bootsmith entries.

## Replace the existing loader

Choose one of these paths.

- **Manual replacement.** Preview with `sudo limine-bootsmith install --force --dry-run`.
  To replace the verified loader and start a fresh menu, run
  `sudo limine-bootsmith install --force`. This also resets an already managed menu.
- **Automatic updates.** Follow the [pacman hook instructions](hooks.md).
  The first hooks installation can replace a verified unowned loader at the
  standard path and start a fresh menu. An existing Bootsmith installation
  record protects the managed menu from a reset on reinstall.

## Check the result

```sh
sudo efibootmgr -v
sudo limine-bootsmith menu list
sudo limine-bootsmith menu check --verify
```

Confirm the intended loader, default and custom entries before rebooting.
Keep the independent boot route until you have booted the new setup.

[Recover an interrupted or completed switch](recovery.md#interrupted-installation).

[All guides](README.md) · [Command reference](commands.md)
