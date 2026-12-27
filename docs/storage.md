# Boot storage

Use `sudo limine-bootsmith storage` to see the logical size of managed payloads
on the selected ESP. It reads the inventory and retained menus without taking
a writer lock. Add `--details` to see each relative path, consuming menu and
byte offset. Use `--json` for scripts.

This example uses fictional dates and digest prefixes for a standard installation.

```text
EFI/Bootsmith/
├── kernels/linux/
│   ├── vmlinuz/250101-1234abcd.bin
│   └── booster/250101-5678efab.img
├── shared/amd-ucode/250101-abcdef01.img
├── media/wallpaper/250101-2345abcd.qoi
└── .state/
    ├── lock
    ├── inventory.toml
    ├── installation.toml
    ├── machines/
    └── backups/250101-89abcdef/
        ├── limine.conf
        └── limine_x64.efi
```

Bootsmith names files with the UTC publication day (`YYMMDD`) and the first
eight hex digits of the content digest. Collisions extend the prefix by two
digits at a time. Full BLAKE2b-512 checksums remain in the inventory and
checksummed Limine paths. Existing bytes are verified before reuse. An
unchanged file keeps its original name across rebuilds. Use the menu to
identify the active generation, since dates can repeat and clocks can change.

Generator entries share the same kernel for a package and standalone microcode
can serve several kernels. Generated initramfs images live under their generator
name, with `-fallback` for the fallback variant. UKIs use `-uki` and `.efi`.
Configured kernels, initrds, EFI images and device trees use `configured/`.
Explicit references to existing boot files stay external.

For the standard `EFI/limine` installation, the state directory is
`EFI/Bootsmith/.state`. A menu at the ESP root uses `.state/root`. Other
installation directories have separate state under `.state/menus/`. All
writers share one volume lock. Backups and their order index must stay
together. Never rename a generation manually.

## Reading storage totals

The JSON result reports bytes. For example, the three-kernel test fixture
used 23,040 bytes with three copies of a 4,096-byte early image and 14,848
bytes with a single shared copy. The totals below exclude the loader, menu,
backup documents, filesystem overhead and host build store.

```json
{
  "active": 14848,
  "rollback_only": 0,
  "reclaimable": 0,
  "unverifiable": 0,
  "total": 14848,
  "shared_files": 1,
  "blockers": []
}
```

Each tracked path counts once. Active includes files used by other retained
live menus. Rollback-only files have consumers exclusively in retained backups.
Reclaimable follows the current cleanup policy. Unverifiable includes unused
files held because menu coverage is incomplete and files that failed verification.
Missing files contribute zero bytes. A shared file has multiple references.
Use `cleanup --all --dry-run --details` to preview a one-time purge.

## Cleanup

`cleanup` rotates ESP backups under `backups/` in the installation state
directory. If Bootsmith cannot delete an expired file because access is denied
or the file is busy, an otherwise successful update or hook warns and exits
successfully. Explicit `cleanup` reports the same failure with a nonzero exit
code. Volume verification and durability failures remain errors.

By default Bootsmith keeps the active generation and two previous generations. Pins, references from retained menus, or verification problems can
keep additional backups. Use `retention.keep_previous` and
`retention.pinned_backups` to control the history. Set `keep_previous = 0` to
rotate out every unpinned, unused previous generation on ordinary updates.
This setting alone leaves the repair copy and host build store in place.
Ordinary cleanup and updates preserve files referenced by the repair copy.
Storage reports files used only by backups or the repair copy as rollback only.

To delete unused managed files, list every other menu that can reference the
files in `retention.additional_configs` and bind any extra volumes they use.
`--complete-inventory` asserts that this list and the volume bindings are
complete. Bootsmith keeps files whose references or contents it cannot verify.

```sh
limine-bootsmith cleanup --dry-run --details --complete-inventory
```

After reviewing the preview, run `cleanup --complete-inventory` to apply it or
set `retention.complete_inventory = true` to enable file cleanup on updates.

## Start fresh or clear history

Both commands below assume your settings account for **every menu and volume**
that can use the managed files. List other menus in `retention.additional_configs`
and configure their volumes first. Both commands override `keep_previous` for one run.

- `sudo limine-bootsmith cleanup --all` keeps the current menu. Add
  `--dry-run --details` to list eligible files without writing.
- `sudo limine-bootsmith reset --prune` builds a fresh menu from installed kernels
  and settings. **Manual edits to the current menu will be lost. Pruning
  removes the verified repair copy even when the menu is unchanged.**
  Pruning starts only after successful publication. With
  `--dry-run`, the final file list depends on builds that haven't run yet.

Both commands remove all unpinned backups, including the backup of the active
menu and its enrolled EFI binary. The live menu and loader stay in place after
pruning. When no other files remain, Bootsmith deletes `.order.toml` and the
`backups/` directory. Later updates can create new backups.

Both commands also remove unused managed boot files,
the verified `before-repair.conf` copy, obsolete builds for this machine
in `hook.producer_store`, and recognized abandoned staging directories.
If cleanup stops after deleting the repair copy, rerunning `cleanup --all`
removes its leftover `before-repair.digest` receipt when valid and unreferenced.
Bootsmith preserves pinned generations and files used by retained menus.
It leaves settings, loader installation, enrollment, and replacement recovery
files in place. Cleanup reports the logical size of the selected files in bytes.

Bootsmith reserves `.bootsmith-work/<machine-id>/` inside the configured
producer store for disposable builds and staging. Keep the store writable
only by trusted producers. Keep personal files outside the reserved workspace.
Cleanup verifies the ownership marker and requires exclusive access to the
store. It leaves other machines' workspaces and lookalike temporary directories
at the store root alone.

After an interrupted update, a generator may still be running. Wait for it
to exit and retry `cleanup --all` in the same process namespace. If Bootsmith
cannot verify that the generator stopped, it keeps the allocation and reports
the path. If workspace ownership is missing or inconsistent, inspect the
directory and move it aside once idle. The next update initializes a new
workspace. Unmarked initialization leftovers are preserved.

If cleanup fails after a reset, the new menu remains published. Resolve the
reported problem and retry `cleanup --all` with the same settings.

[All guides](README.md) · [Command reference](commands.md)
