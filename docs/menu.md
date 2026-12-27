# Inspect and edit a menu

On an installed system, run `limine-bootsmith menu check` or `limine-bootsmith menu list`.
Bootsmith looks for its installation record, then direct firmware evidence,
then the standard loader layout. It searches for a sibling menu first.
Use `--boot-root` and `--efi-loader` for another mounted layout. Checking a
menu writes no deployment state and requires no kernel generator. To check
a separate file, specify its target explicitly.

```sh
limine-bootsmith config check ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith config list ./limine.conf --target UEFI/x86-64/x86-64
limine-bootsmith config show ./limine.conf 'Arch Linux/linux' --target UEFI/x86-64/x86-64
```

`check` expands macros and applies static rules for the selected boot target
based on Limine 12.11.3. It checks URI syntax. Repeat `--target` for a shared
config or use `--syntax-only` for a target-independent check. In CI,
`--warnings-as-errors` makes warnings fail the check.

### Verify installed files

Run `sudo limine-bootsmith menu check --verify` to read local files and
compare them with menu checksums and managed inventory records. For example,
a menu with two kernels and two initramfs images might report

```text
Menu     /boot/EFI/limine/limine.conf
Target   UEFI/x86-64/x86-64
Default  Arch Linux/linux (resolved)
Files    4 verified
0 errors, 0 warnings
```

The default is the selected row for each target. Without an explicit selector
the first visible row is implicit. A directory can be selected without
selecting any kernel inside it. The report also indicates disabled autoboot.

Verification covers visible entries and global resources. File diagnostics
identify affected entries and mark the default. A shared file is hashed once
per resolved file identity. Each menu reference is checked against its own
checksum. If any digest disagrees, the file counts as failed once. A missing
menu checksum produces a warning even when the managed inventory verifies the
file. A readable file with no expected digest counts separately.

Malformed checksums are errors during verification, including on optional
resources and recovery add-ons. A locator that cannot be parsed counts as
unresolved. Missing and unresolved references are errors. Remote references
are skipped with a warning. These counts describe references because there may be no
local file to identify. Unreadable files are errors. Check the original file
before refreshing a mismatched checksum. `menu show ENTRY --resolve` shows
local paths without hashing files.

Before reporting results, Bootsmith rechecks the menu, inventory, and each
local binding. It compares file identity, size and timestamps with the
observations taken during hashing. If these change, retry after the update
finishes. This check cannot guarantee an atomic snapshot of concurrent writes.

This read-only check never runs generators or fetches remote files. A retained
entry can pass verification after a failed upgrade. Verification cannot
establish update success, firmware selection or bootability.

With `--json`, see `verification.defaults` and `verification.coverage` in
`result`, or in `error.details` when checks fail. File diagnostics include
`references` with the target, entry, file URI without its checksum, role, default flag and source span.
When an entry has no usable selector, its references identify the header by
line number. Global references have a null entry. See the [command reference](commands.md)
for exit codes.

### Select and edit entries

Copy the escaped entry path printed by `list` verbatim and quote it in the
shell. A slash, backslash or hash in a title needs the displayed escape.
Repeated `menu add` calls create distinct entries. Identical siblings use
paths such as `Rescue`, `Rescue#1` and `Rescue#2`. Removing or moving a
sibling can renumber these paths. Inspect the menu before retrying an
interrupted addition. When removing a selected default, supply
`--select-default ENTRY` for the resulting menu or use `--clear-default`
to select the first visible row. To edit a manual entry,
use the same `--settings` file for both commands. The `edit` command rejects
`--boot-config` and other boot path overrides. Replace `Rescue`
with a manual entry from that menu.

```sh
limine-bootsmith menu list --settings ./settings.toml
limine-bootsmith menu edit --settings ./settings.toml 'Rescue' --title 'Rescue Linux' --dry-run
```

Only `--color` and `--json` apply globally. Put deployment and build options
after the command, as in `update --settings ./settings.toml --jobs 2`.
Use `menu order` to move an entry. Use `menu default` and `menu timeout`
to change the default or the countdown.

## Formatting

**Use `menu fmt` for installed menus.** A standalone file path cannot prove
that a loader does not use it. The `config` commands never check firmware,
load deployment settings or renew enrollment. Editing a live file directly
can prevent boot. In-place changes reject symlinks, hard links, files under
`/boot` or `/efi`, and recognizable Bootsmith state or deployment trees.
They replace a regular file atomically after checking its identity and contents.

```sh
limine-bootsmith config fmt --check ./limine.conf
limine-bootsmith config fmt --stdout - < ./limine.conf
sudo limine-bootsmith menu fmt --check
```

To write the result, run `limine-bootsmith config fmt ./limine.conf` for the offline file
or `sudo limine-bootsmith menu fmt` for the installed menu.

Formatting preserves comments, line endings, generated sections and macro
definitions. Ambiguous macro-generated lines retain their spacing. Both
`fmt --check` commands exit 0 for unchanged input, 1 for formatting differences
and 2 on error. A deployed change can affect measured boot. Bootsmith keeps
the installed loader version, renews enrollment and signing when required,
and updates the managed fallback with the menu. It skips publication when
the formatted bytes already match.

For offline edits use Limine URIs and specify the boot target. Replace the
file with `-` and add `--dry-run` to read stdin and print the edited document.
The settings section stays protected even without a settings file.

An offline edit writes the shared source. A single `--target` selects the
view used for editing and validation. Replacing a path containing `${ARCH}`
with a literal changes it for all architectures. Repeat `--target` on
`config add`, `edit` or `remove` to check a shared edit and see its effects
for each target. Selectors must identify the same authored entry across
these views. A valid URI alone cannot establish kernel architecture.

```sh
limine-bootsmith config edit ./limine.conf Rescue --title Backup \
  --target UEFI/x86-64/x86-64 --target UEFI/aarch64/aarch64 --dry-run
```

```sh
limine-bootsmith config add ./limine.conf Rescue --target UEFI/x86-64/x86-64 --kernel 'boot():/rescue'
limine-bootsmith config edit ./limine.conf Rescue --target UEFI/x86-64/x86-64 --title Backup
limine-bootsmith config remove ./limine.conf Backup --target UEFI/x86-64/x86-64
```

## Managed menu entries

Bootsmith keeps ownership information in `#@` source annotations. The visible
`comment:` shows the installed kernel release. It includes the generator when
the title omits it and adds `UKI` for unified kernel images.

```ini
/+Arch Linux
    #@bootsmith group 1234567890abcdef1234567890abcdef
//linux-custom
    #@bootsmith entry linux-custom/booster
    comment: Linux 6.12 · Booster
    protocol: linux
```

This excerpt omits boot paths. A fallback entry adds `fallback` after the
generator on the annotation line. Entries from `[entries]` use
`#@bootsmith-settings` followed by their settings key.

A rebuild reapplies producer-controlled boot options and generated titles.
Edits to these fields in a menu or offline copy may therefore be temporary.
For persistent extra arguments on a packaged kernel, configure its package
base in settings. For example, to append two arguments to Linux, use

```toml
[kernels.linux]
cmdline.append = "quiet splash"
```

Edit settings-owned entries under `[entries]`. A settings override takes
precedence over a handwritten value while active. Removing the override
restores the original displaced value.

Keep annotations with their entries when editing by hand. Leave them out
when copying an entry to make a manual one. Duplicate or malformed ownership
annotations prevent an update. Bootsmith refreshes the generated description
directly below its annotation on rebuild. For a personal description, put an
ordinary `#` note between the annotation and your `comment:` line.

[All guides](README.md) · [Command reference](commands.md)
