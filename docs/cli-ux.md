# Proposed Bootsmith CLI and hook UX guidelines

**Do what the command promises, automatically. Stop only the work that depends
on a missing guarantee.** Judge success by what the user asked Bootsmith to
achieve. The same problem can deserve different outcomes in different commands.

## What the user can expect

| Invocation | Expected outcome |
| --- | --- |
| `menu check`, `menu list`, `menu show` | Find and explain the menu without changing it or requiring a working build environment. Make paths from `list` usable verbatim as selectors. |
| `install` | Install and verify the loader and menu, register Bootsmith first in UEFI boot order, and preserve the relative order of other entries and any one-time boot choice. |
| `update` | Bring installed kernels and the menu up to date. Repair missing managed files, preserve manual entries and the selected default where valid, and renew checksums and enrollment as needed. |
| `rebuild linux-lts` | Rebuild that kernel and publish the changes needed to use it. Leave unrelated kernels alone. |
| `refresh` | Refresh checksums and enrollment within the selected scope. Leave kernel builds and unrelated menu settings alone. |
| `reset` | Save the old menu and build a fresh one. The verb already expresses intent. |
| `cleanup` | Apply retention and remove only files whose ownership and lack of references are established. Explain retained files on request. |
| Package hook | Finish the maintenance implied by the package transaction without a terminal, questions, or a follow-up command on success. |

## How a command should flow

1. **Infer the ordinary case.** Honor explicit choices, use verified installation
   records and running-system evidence, then try the standard layout. Missing
   optional settings are normal. If an explicit target is invalid, identify it
   and give the smallest correction. Never silently switch destinations.
2. **Do the implied work.** A verified missing managed loader can be restored.
   A clean standard ESP can support a first install during update. An existing
   foreign loader changes the decision. Replacing it requires a deliberate
   choice such as `install --force`. Keep ownership, signing and target checks.
3. **Keep the normal path prompt-free.** Avoid a second confirmation, required
   preview, or separate apply step. Reserve flags for real choices such as
   adopting legacy entries or asserting a complete cleanup inventory.
   Let users persist recurring choices in settings.
4. **Validate each dependency where it matters.** A broken optional OS scan
   should leave unrelated builds free to proceed. An unverified ESP blocks
   writes to it. Never interpret an incomplete scan as proof that a file is
   unused. Keep the loader, menu and required signatures consistent.
5. **Publish independent successes.** Preserve previous entries and referenced
   artifacts for failed builds when safe. If the remaining state cannot support
   a consistent publication, leave the prior installation intact. On a fresh
   menu follow the existing all-kernels requirement.
6. **Report the resulting state.** Say what changed, what remains in use,
   and what still needs attention. Distinguish files written from firmware
   registration and from a successful boot. Give one specific recovery action
   when the user needs to intervene.

## Decide the outcome by impact

| Situation | Expected behavior | Result |
| --- | --- | --- |
| Already current, no relevant hook targets, or optional feature disabled | Finish quietly | Success |
| Optional discovery incomplete or old backup could not be pruned after a successful update | Keep uncertain files, summarize the issue once | Success with warning |
| Explicit cleanup cannot remove an eligible backup | Report the affected path and reason | Nonzero, partial if other work succeeded |
| Kernel metadata cannot be inspected | Preserve uncertain entries and queued removals. Report the affected path and continue independently verifiable builds. | Nonzero for incomplete requested work |
| Two installed versions share a package base | Exclude both from preview and execution. Report the conflict before building either version. | Nonzero for affected requests |
| Reset, fresh installation or snapshot reconciliation has an incomplete inventory | Leave the active menu intact and explain which kernel files need repair. | Nonzero, error |
| Explicit cleanup cannot establish workspace ownership or generator inactivity | Keep the workspace and report the blocker. Retry after the generator exits or ownership is resolved. | Nonzero for incomplete cleanup |
| One requested kernel fails while others publish safely | Name the failed kernel and say whether its previous entry was retained | Nonzero, partial |
| Firmware confirms registration but keeps another entry first | Report the registered entry and the exact command to prioritize it | Success with warning |
| Install writes files but cannot confirm firmware registration | Report both facts and the retry action | Nonzero, partial |
| Wrong mount, ambiguous write target, or required signing unavailable | Block affected publication and explain how to resolve it | Nonzero, error |

An optional step becomes essential if the requested outcome depends on it.
For example, leaving an old backup is usually harmless. Insufficient space
for a safe publication blocks that publication. Never delete uncertain files
to make an update succeed.

## Hooks should behave like unattended CLI commands

- Share planning, locking, verification, publication and outcome rules. Read
  stdin only for the documented input protocol. Never ask a hook to confirm.
- Rebuild affected kernels for kernel changes and all kernels for shared build
  inputs. Capture ownership before removal and reconcile against the installed
  inventory afterward.
- Coalesce first-install work until all inputs are present. Retry unfinished
  work without resetting an owned menu. A reinstall is routine maintenance.
- Make the hooks package's first-install replacement behavior visible before
  installation. Installing the CLI alone stays passive. After a hook failure,
  distinguish committed package changes from pending boot work.

## Output and help

Lead with the result. Keep routine success short, label concurrent build output
by kernel and variant, and put diagnostics on stderr. Avoid repeated warnings
for one cause. For example, a completed update could say

```text
Updated linux and linux-lts. Kept linux-lts as the default.
Warning: Could not remove one expired backup. Retry with limine-bootsmith cleanup.
```

Keep stdout machine-readable with `--json`. Include structured warnings and
affected items so automation can distinguish incomplete work from advice
without parsing prose. Keep strict checks such as `menu check --warnings-as-errors`
opt-in. Color must never carry meaning alone.

Help should name the default action and any surprising side effects.
`--dry-run` should use the same target selection and available preflight
checks as execution, show planned changes, and state what remains untested.
A preview that skips generators cannot promise successful builds.

## First changes to consider

1. [Update result handling](../crates/limine-bootsmith/src/cli.rs) currently counts every cleanup
   failure toward partial failure. Separate harmless post-publication retention
   failures from errors affecting requested work or safe recovery. Test the
   same pruning failure under update, hook maintenance and explicit cleanup.
2. [Command help](../crates/limine-bootsmith/src/cli/args.rs) describes update as building kernel
   entries. Mention automatic first installation and managed loader repair.
   Explain that reset saves and replaces the menu.
3. [Result rendering](../crates/limine-bootsmith/src/cli/output.rs) prints general warnings to stderr.
   Include them in the versioned JSON result too. Test exit status, stdout
   and stderr together for success, warnings, partial publication and errors.

For each new behavior, test the ordinary invocation with no extra flags, a
repeat run, a missing optional input and a missing required input. For hook
paths also test closed stdin where no targets are expected and retry after
interruption. Assert which files changed and which survived.

See the [user guide](guide.md), [Arch hook lifecycle](../packaging/arch/README.md),
[hook wrapper](../packaging/arch/limine-bootsmith-hook), [build and publication
logic](../crates/limine-bootsmith-system/src/arch.rs), [optional discovery](../crates/limine-bootsmith-system/src/application/boot_options.rs) and
[CLI integration tests](../crates/limine-bootsmith/tests/cli.rs) for the current behavior.
