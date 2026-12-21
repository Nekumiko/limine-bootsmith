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

## Core architecture principles

1. **Distinguish absence from uncertainty.** Never infer removal from incomplete discovery. Keep missing, unavailable, invalid, and unresolved states distinct.
2. **Keep identities independent.** Distinguish logical entries, artifact contents, volumes, configuration revisions, and deployment generations. A change to one need not change the others.
3. **Bind evidence to its context.** Revalidate when the revision, artifacts, volumes, or boot targets covered by a check change.
4. **Resolve semantics, preserve authorship.** Evaluate macros, aliases, and defaults for each affected target. Trace edits back to the authored source and preserve unrelated text.
5. **Read broadly, write narrowly.** Account for every consumer of shared state. Limit changes to what the operation is authorized to manage.
6. **Choose atomicity by dependency.** Commit dependent changes together and publish independent successes separately. Distinguish planned, committed, and deferred work.
7. **Require proof before reclamation.** Verify ownership and rule out remaining references before deletion. Treat rollback, repair, and pending recovery dependencies as live.
8. **Design writes for recovery.** Make interrupted transitions recognizable and safe to resume or reverse. Test failure and retry at durability boundaries.
9. **Make guarantees explicit at boundaries.** Encode safety assumptions in validated types or explicit state, or check them where the operation depends on them.

## Rust formatting

Use `./scripts/fmt` to format the workspace with nightly rustfmt. Run
`./scripts/fmt --check` to check formatting without writing files.

## What to commit

Keep implementation plans, design proposals, drafts, and scratch notes local.
Do not commit them unless explicitly requested. Put local working documents in
`.artifacts/` and check the staged paths before committing.

## Git commit messages

- Use `<type>: <summary>` for ordinary commits. Choose `feat` for new behavior, `fix` for bug fixes, `refactor` for changes that preserve behavior, `perf` for performance improvements, `docs` for documentation, `test` for tests, and `chore` for maintenance.
- Start the summary with a lowercase imperative verb, name the specific outcome, and omit the final period. Aim for 72 characters or fewer including the prefix.
- Keep each commit focused on one logical change. When the reason or consequences are unclear from the subject, add a blank line and explain them in the body.
- Reserve `Release <version> with <highlight>` for release commits. Use the bare version number and summarize the main user-facing change.

Examples

```text
fix: preserve repair copies when a reset changes nothing
feat: automate Limine setup through Arch hooks
docs: define the Git commit message convention
Release 0.3.2 with full cleanup of unpinned backups
```
