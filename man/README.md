# Bootsmith manual pages

Run from the repository root with the workspace toolchain, Python 3.11+
and `cmark`. Reading installed pages only requires a man reader.

```sh
./scripts/build-man
man -M "$PWD/target/man" limine-bootsmith
man -M "$PWD/target/man" 5 limine-bootsmith-settings
man -M "$PWD/target/man" 7 limine-bootsmith-recovery
```

To install the built pages under `/usr/local/share/man`, run
`sudo ./scripts/install-man`. For package staging, set `PREFIX=/usr`
and `DESTDIR` to the staging directory. Both scripts accept an optional
first argument naming a separate manual build directory.

## Editing the manuals

- Section 8 uses the [Clap definitions](../crates/limine-bootsmith/src/cli/args.rs)
  for syntax, scoped options, choices and defaults. Add a paragraph for
  each public command in [commands.txt](commands.txt), with one empty line
  between blocks. Lines beginning with `>` are example arguments.
- Section 5 uses [settings](../docs/settings.md) and [manifests](../docs/manifest.md).
- Section 7 uses [hooks](../docs/hooks.md) and [recovery](../docs/recovery.md).

Keep the shared prose in CommonMark and put navigation links at the end.
The build omits the recovery navigation table. Update [date](date) when
revising the manuals. Run `./scripts/check-docs` to check the staged
hierarchy with man-db and groff.
