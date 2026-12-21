# Third-party notices

## mkinitcpio 42.2

Copyright belongs to the mkinitcpio contributors. The following files are
distributed under [GPL-2.0-only](LICENSES/GPL-2.0-only.txt). See the
[mkinitcpio source](https://gitlab.archlinux.org/archlinux/mkinitcpio/mkinitcpio)
and [Arch package metadata](https://archlinux.org/packages/core/any/mkinitcpio/).

- [Stock hook fixture](crates/limine-bootsmith-system/tests/fixtures/mkinitcpio-42.2-install.hook) is the
  original `90-mkinitcpio-install.hook` from Arch's mkinitcpio 42.2 package.
- [Bootsmith install hook](packaging/arch/90-mkinitcpio-install.hook) is
  adapted from that hook. It invokes Bootsmith and adds triggers for
  supported generators, kernel metadata, and microcode.
