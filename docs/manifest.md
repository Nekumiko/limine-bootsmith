# Build manifests

A producer writes a TOML manifest and its completed artifacts to a trusted
directory. Use `limine-bootsmith deploy MANIFEST` to publish them without
running kernel generators. A producer can also use the Rust `ProducerStore`
API to persist a build.

## Format

Set `version = 1`, `owner` to the machine's 32 hexadecimal digit ID and
`title` to the group name. Optional `priority` is an unsigned 32-bit integer.
Use `[[entries]]` for each publication. The optional `remove` array lists
entry keys to retire explicitly.

Each entry requires a `key`, `title`, `targets` and `boot`. A key contains
`id`, a `variant` of "normal" or "fallback" and an optional `generator`.
Targets use firmware/CPU/loader strings. An entry can also carry a
`description` and a `generated_title` flag (default false).

## Payloads

The `boot.type` field selects the payload.

- `linux` requires a `kernel` artifact and accepts ordered `initrds` (artifacts or URI strings) and a `command_line`.
- `efi` and `uki` require an `image` artifact.
- `externalefi` uses a `uri` and optional `command_line`.
- `recovery` references the `image` and `addon` together.
- `firmware` identifies an option by `description` and `fingerprint`.

An artifact contains a producer-relative `path` and a 128-digit hexadecimal
BLAKE2b-512 `digest`. The optional `gzip` flag defaults to false. Preserve
producer metadata such as `configured_origin` and `early` when replaying
builds. Bootsmith rejects changed artifacts and paths escaping the store.

## Example

Substitute the real owner, target and digest of the adjacent EFI image
before deploying this template.

```toml
version = 1
owner = "abcdef1234567890abcdef1234567890"
title = "Independent"

[[entries]]
key = { id = "rescue", variant = "normal" }
title = "Rescue"
targets = ["UEFI/x86-64/x86-64"]
boot = { type = "efi", image = { path = "rescue.efi", digest = "REPLACE_WITH_DIGEST" } }
```

[All guides](README.md) · [Kernel builds](kernels.md) · [Producer test](../crates/limine-bootsmith-core/tests/producer.rs)
