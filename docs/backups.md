# Menu backups

Use the full ID from the selected deployment’s history. The list shows
published backups newest first and marks active config matches, pins,
staged candidates and verification failures. `show` preserves the saved bytes.
If the active menu is missing or unreadable, `list` and `show` still work
and report a warning. The diff goes from the active menu to the saved menu.
These inspections are read-only.

```sh
sudo limine-bootsmith menu backup list
```

Replace BACKUP_ID with the full ID from the list.

```sh
sudo limine-bootsmith menu backup show BACKUP_ID
sudo limine-bootsmith menu backup diff BACKUP_ID
```

## Restore a saved menu

To replace the active menu with the selected backup, use the same ID.

```sh
sudo limine-bootsmith menu backup restore BACKUP_ID
```

Alternatively, `sudo limine-bootsmith menu backup restore --previous`
selects the newest verified, published config with different bytes. It skips
staged candidates. Ambiguous order or an unverifiable published candidate
stops selection. After an interrupted switch, inspect the recovery result
before selecting again. Retry with the reported ID because another successful
`--previous` can undo the first restore.

Restore checks the saved config, referenced files and visible firmware
entries. It requires each firmware name to match a unique option and checks
any recorded fingerprint. It preserves the outgoing menu under the
[retention policy](storage.md#cleanup) and keeps the installed loader version. It
renews enrollment and signing when required. It never restores an old
executable or rebuilds a kernel. Settings and installed packages stay
unchanged, so a later update can regenerate settings-owned entries.
`maintenance recover --restore-previous` applies only to a pending switch.

[All guides](README.md) · [Command reference](commands.md)
