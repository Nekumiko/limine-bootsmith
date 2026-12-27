# Build and test Bootsmith

Use Rust 1.100.1 or later. Run these commands at the workspace root.

```sh
cargo build --release --locked
./target/release/limine-bootsmith --help
```

For manual use, install the executable and [manual pages](man/README.md).

```sh
sudo install -Dm755 target/release/limine-bootsmith /usr/local/bin/limine-bootsmith
```

Packaged hooks call `/usr/bin/limine-bootsmith`. A copy in `/usr/local/bin`
can cause the shell and hooks to run different versions. See
[Arch packaging](packaging/arch/README.md) for package installation paths.

## Workspace

- [limine-config](crates/limine-config/README.md) parses and edits Limine source and evaluates it for specific targets.
- [limine-bootsmith-core](crates/limine-bootsmith-core) verifies artifacts, manages entries and publishes [manifests](docs/manifest.md).
- [limine-bootsmith-system](crates/limine-bootsmith-system) discovers the host, runs builds and binds operations to boot volumes.
- [limine-bootsmith](crates/limine-bootsmith) parses CLI arguments and reports results to users and scripts.

## Verification

```sh
cargo test --workspace --locked
./scripts/fmt --check
./scripts/check-docs
```

Formatting uses nightly rustfmt. Run `./scripts/fmt` to apply it.
When changing CLI behavior, check the [UX guidelines](docs/cli-ux.md)
and update the [manual sources](man/README.md). Keep read-only examples
separate from commands that publish changes. Explain consequences before
the command and include the expected result when it helps diagnose problems.
For hooks, also run the [pacman transaction test](packaging/arch/README.md#verifying-the-hooks-package).
