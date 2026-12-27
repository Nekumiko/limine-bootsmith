# Recovery

| What happened? | Where to start |
| --- | --- |
| A kernel or generator failed | [Retry failed builds](#failed-builds) |
| The hooks package failed during installation | [Retry the bootstrap](hooks.md#retry-a-failed-bootstrap) |
| Installation or replacement stopped midway | [Resume or undo the switch](#interrupted-installation) |
| The menu changed unexpectedly | [Compare and restore backups](backups.md) |
| The boot partition is full | [Inspect storage](storage.md) |
| Firmware registration failed | [Check registration](installation.md#firmware-registration) |

## Failed builds

On an existing menu, a failed update can still publish successful builds.
Check the retained entries before rebooting.

```sh
sudo limine-bootsmith menu list
sudo limine-bootsmith menu check --verify
```

Fix the reported generator or kernel problem and run the suggested
`rebuild` command with the original settings. A fresh install needs every
required build to succeed. See [update outcomes](kernels.md) for pending
removals and firmware retries. Checking local files cannot prove bootability.

## Interrupted installation

If `update` finds an interrupted first installation, it finishes the pending
file switch and continues with the currently installed kernels. For a failed
hooks installation, use the [bootstrap retry](hooks.md#retry-a-failed-bootstrap).

Use `maintenance recover` to finish a pending on-disk config and loader switch.
Use `maintenance recover --restore-previous` if the pending switch has a usable
previous pair. After recovering the files from an interrupted first install,
rerun `install` to finish firmware registration. After an interrupted loader
repair, use `install --preserve-boot-order` to retain the current priority.

Replacement saves the previous files in a unique directory under
`replacements/` in the installation state directory. While a switch is pending,
use the recovery commands above. For a completed switch, boot independent
recovery media, mount the verified ESP, and use the saved `transaction.toml`
to match each destination and original hash. Restore `old-primary.efi` and
`old-primary.conf` together. If the sibling menu was absent, remove the new
sibling to expose the old root menu. Restore the original installation and
enrollment markers and undo newly created fallback files only after checking
their recorded hashes. Keep referenced assets and backups until both boot
paths have been tested.

See the [Arch installation guide](hooks.md) for pacman hooks and
CachyOS Recovery.

[All guides](README.md) · [Command reference](commands.md)
