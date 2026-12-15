## Compatibility during 0.x.y

The project’s design is still evolving during `0.x.y`. Support only the current design. Do not write migrations for previous schemas or APIs, maintain backward compatibility, or keep legacy code paths.

## Core UX principles for the CLI and hooks

1. **Work out of the box.** Discover reliable defaults and require configuration only when necessary. Never guess a write target.
2. **Trust the command.** Perform its expected effects without prompts, mandatory previews, or extra apply flags.
3. **Repair predictable problems automatically.** Restore missing managed files and refresh stale checksums while enforcing required signing.
4. **Preserve user choices.** Honor explicit settings, keep custom entries and valid defaults, and require explicit intent to take ownership.
5. **Keep independent work moving.** Publish safe successes and retain usable prior entries for failed builds. Incidental cleanup failures should only warn during updates.
6. **Make retries safe.** Repeated runs should finish pending work without duplicating entries or repeating destructive setup.
7. **Treat hooks as first-class callers.** Share CLI behavior and run unattended without a terminal.
8. **Report the outcome.** Keep success brief. Exit nonzero for incomplete requested work and explain what succeeded, what remains usable, and how to recover.

See [CLI UX guidelines](docs/cli-ux.md) for examples and test cases.
