# Check a menu without root

With the CLI installed, paste this into a shell. Replace `check` with `list`
to reproduce the [sample output](../README.md#inspect-a-menu).

```sh
limine-bootsmith config check - --target UEFI/x86-64/x86-64 <<'MENU'
default_entry: Arch Linux/linux
/+Arch Linux
//linux
    protocol: linux
    path: boot():/vmlinuz-linux
//linux-lts
    protocol: linux
    path: boot():/vmlinuz-linux-lts
/Rescue
    protocol: efi
    path: boot():/rescue.efi
MENU
```

Expected output

```text
Checked <stdin> (UEFI/x86-64/x86-64) — 0 error(s), 0 warning(s)
```

This checks the menu text for the selected target. The referenced files
do not need to exist.

## Build in a local directory

Use a fresh directory. This runs the configured generator and its hooks
with host inputs. The subshell only limits the lifetime of the variable.

```sh
(
    set -e
    mkdir bootsmith-test
    export LIMINE_BOOTSMITH_OUTPUT_DIR="$PWD/bootsmith-test"
    limine-bootsmith reset
    limine-bootsmith menu list
    limine-bootsmith update --dry-run
)
```

Bootsmith writes the menu and boot files under `$LIMINE_BOOTSMITH_OUTPUT_DIR/boot`
and the build store under `$LIMINE_BOOTSMITH_OUTPUT_DIR/kernels`. Local output
writes an unenrolled test menu, allows unsigned UKIs, and skips adding entries
discovered from the host.
Put any files referenced by `boot():` paths in the test `boot` directory.
Create that subdirectory first if you want to run `reset --dry-run` before
the first publication. Menu inspection, backups, restore and cleanup
also use the local destination. Installation, hooks and snapshot callbacks
reject local output. An invalid local destination stops the command.

[All guides](README.md) · [Command reference](commands.md)
