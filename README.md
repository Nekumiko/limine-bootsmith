# Limine Bootsmith

Bootsmith builds initramfs images and keeps your [Limine](https://limine-bootloader.org/)
boot menu in sync with the kernels installed on Arch Linux and CachyOS.
You can also use it to check or edit a menu by hand.

[User guide](docs/guide.md) · [Pacman hooks](packaging/arch/README.md) · [Example settings](packaging/arch/settings.toml.example)

## Getting started

### 1. Install Bootsmith

Bootsmith is available in the Arch User Repository (AUR).

- [limine-bootsmith](https://aur.archlinux.org/packages/limine-bootsmith) provides
  the CLI. Install this alone to inspect a menu or manage updates manually.
- [limine-bootsmith-hooks](https://aur.archlinux.org/packages/limine-bootsmith-hooks)
  adds automatic pacman updates and CachyOS Recovery callbacks. **Installing the
  hooks can change your boot files immediately and put Bootsmith first in
  UEFI boot order.** Read the
  [hook installation notes](packaging/arch/README.md) before switching providers.

#### Build the CLI from source

Alternatively, use Rust 1.100.1 or later from the repository root.

```sh
cargo build --release --locked
./target/release/limine-bootsmith --help
sudo install -Dm755 target/release/limine-bootsmith /usr/local/bin/limine-bootsmith
```

This installs the CLI for manual use. Packaged hooks call
`/usr/bin/limine-bootsmith` directly. A separate copy in `/usr/local/bin` can
cause your shell and the hooks to run different versions.

### 2. Check your menu

If you already use Limine, these commands show which menu Bootsmith found,
its entries and the selected default. Both are read-only.

```sh
sudo limine-bootsmith menu check
sudo limine-bootsmith menu list
```

For a standalone file, specify the target explicitly.

```sh
limine-bootsmith config check ./limine.conf --target UEFI/x86-64/x86-64
```

A successful check covers syntax and boot settings. You still need a boot
test to confirm the kernel starts.

### 3. Preview your first update

With Limine and a supported generator (mkinitcpio, Booster or dracut) installed,
preview the selected kernels and build inputs. Bootsmith builds a separate entry
for each supported generator on `PATH` by default. To limit the selection, set
[`hook.generator`](packaging/arch/README.md#kernel-and-menu-settings). The preview
leaves boot files untouched.

```sh
sudo limine-bootsmith update --dry-run
```

Setting up Limine for the first time? Follow the [installation guide](docs/guide.md#install-limine).
You can also [build a test menu in a local directory](docs/guide.md#try-bootsmith-in-a-local-directory).

## Everyday commands

Routine updates preserve manual entries and the selected default. On a clean
standard EFI System Partition (ESP), `update` can also install Limine for the
first time. For automatic updates after kernel upgrades, see
[Pacman hooks](packaging/arch/README.md).

| Task | Command |
| --- | --- |
| Preview changes | `sudo limine-bootsmith update --dry-run` |
| Rebuild all kernels and update the menu | `sudo limine-bootsmith update` |
| Rebuild one kernel | `sudo limine-bootsmith rebuild linux-lts` |
| [Inspect managed files and their sizes](docs/guide.md#boot-storage) | `sudo limine-bootsmith storage --details` |
| [Preview removal of unpinned history and unused files](docs/guide.md#cleanup) | `sudo limine-bootsmith cleanup --all --dry-run --details` |
| [Replace the menu and prune history](docs/guide.md#cleanup) | `sudo limine-bootsmith reset --prune` |
| Refresh checksums and enrollment | `sudo limine-bootsmith refresh` |
| Inspect an entry by its path from `list` | `sudo limine-bootsmith menu show 'CachyOS/linux-cachyos'` |

## Configuration

Set only the options you want to change in `/etc/limine-bootsmith/settings.toml`.
This example extends the menu timeout from five seconds to ten.

```toml
[limine]
timeout = 10
```

Run `sudo limine-bootsmith update` to apply the change.

- [Choose generators and configure kernel builds](packaging/arch/README.md#kernel-and-menu-settings)
- [Customize the menu and add entries](docs/guide.md#configuration)
- [Format a file or installed menu](docs/guide.md#formatting)
- [Inspect and restore menu backups](docs/guide.md#menu-backups)
- [Manage backups and unused files](docs/guide.md#cleanup)
- [Recover an interrupted installation](docs/guide.md#recovery)

## Rust libraries

- [limine-config](crates/limine-config) parses and edits menus while preserving comments and formatting.
- [limine-bootsmith-core](crates/limine-bootsmith-core) verifies and deploys boot artifacts from a [build manifest](crates/limine-bootsmith-core/tests/producer.rs#L124-L137).
- [limine-bootsmith-system](crates/limine-bootsmith-system) binds host deployments and runs builds, updates and recovery through typed requests.

Run `cargo test` at the workspace root to test all four packages. To install
the executable from source, run `cargo install --locked --path crates/limine-bootsmith`.

## License

[MIT](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
