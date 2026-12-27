# Command reference

Run `limine-bootsmith --help` or append `--help` to a command for syntax.
With the [manuals installed](../man/README.md), use `man limine-bootsmith`
or `man limine-bootsmith-menu`. Nested commands appear on the parent page.

| Command | Use it to |
| --- | --- |
| [config](menu.md) | Validate, format or edit an explicit file or stdin |
| [menu](menu.md) | Inspect or edit the installed menu and [restore backups](backups.md) |
| [install](installation.md) | Install the loader and register it with firmware |
| [update](kernels.md) | Rebuild installed kernels, repair missing managed files or install on a clean standard ESP |
| [rebuild](kernels.md) | Rebuild one package base or all installed kernels |
| [deploy](manifest.md) | Publish completed producer manifests |
| [refresh](kernels.md) | Refresh checksums and enrollment without rebuilding |
| [checksums](kernels.md) | Refresh or clear selected checksums |
| [storage](storage.md) | Inspect managed bytes and their consumers |
| [cleanup](storage.md#cleanup) | Rotate backups and reclaim unused files |
| [reset](storage.md#start-fresh-or-clear-history) | Replace the menu, discarding manual edits |
| [maintenance](recovery.md) | Recover an interrupted publication or prune managed files |

Section 5 covers `limine-bootsmith-settings` and `limine-bootsmith-manifest`.
Section 7 covers `limine-bootsmith-hooks` and `limine-bootsmith-recovery`.

## Options and exit status

Only `--json` and `--color auto|always|never` are global output options.
Place build and deployment overrides after the command. Use the same
settings and volume overrides when retrying. Standalone `config` commands
ignore deployment settings.

Exit 0 indicates success. Exit 1 indicates failure or incomplete work.
Invalid invocation exits 2. For `fmt --check`, 0 means unchanged, 1 means
formatting differs and 2 means an error occurred.

## JSON output

```sh
limine-bootsmith --json config check ./limine.conf --target UEFI/x86-64/x86-64
```

Read one object from stdout. Keep stderr separate for human diagnostics.
Check `schema_version` (currently 1) and `status` before using command-specific
fields. A missing result or invalid output is not evidence of an empty menu.

- `ok` carries a command-specific `result`.
- `partial` includes a result and an error. Some builds may already be live.
  Inspect `result.failures`, `result.discovery_issues` and
  `result.registration_retry` when present. Retry only after resolving the reported problem.
- `error` carries an `error` object. For example, `error.code` is
  `format_required` for formatting differences. A result can still be present.

Inspect `warnings` when supplied. A successful command can report deferred
cleanup. See [recovery](recovery.md) for what to do after a partial update.

[All guides](README.md) · [Files and directories](files.md)
