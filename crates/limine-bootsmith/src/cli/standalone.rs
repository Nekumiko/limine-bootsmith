use super::*;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

pub fn raw(text: String, data: serde_json::Value) -> ResultOutput {
    let mut out = ResultOutput::new(text, data);
    out.raw = true;
    out
}

pub fn check(changed: bool) -> ResultOutput {
    let mut out = ResultOutput::new(
        if changed {
            "Formatting required"
        } else {
            "Already formatted"
        },
        json!({"would_change":changed}),
    );
    out.format_difference = changed;
    out
}

pub fn run(args: &Invocation, path: &Path) -> Outcome<ResultOutput> {
    let stdin = path == Path::new("-");
    let command = &args.request.command;
    let write = !command.dry_run()
        && !args.stdout
        && !matches!(command, Operation::List(_) | Operation::Show { .. });
    if write && stdin {
        return Err("stdin requires --check, --stdout or --dry-run".into());
    }
    let mut source = String::new();
    let original = if stdin {
        io::stdin().read_to_string(&mut source)?;
        None
    } else {
        let mut file = File::options()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err("expected a regular file".into());
        }
        file.read_to_string(&mut source)?;
        Some(file)
    };
    let document = Document::parse(&source)?;
    let target = || args.target.ok_or("supply --target FIRMWARE/CPU/LOADER");
    let mut warnings = Vec::new();
    let candidate = match command {
        Operation::List(_) => return inspect_list(&document.semantic(target()?)?),
        Operation::Show { selection, .. } => {
            return inspect_entry(&document.semantic(target()?)?, selection, None);
        }
        Operation::Format { .. } => limine_bootsmith_core::ownership::format(&document, &[])?,
        _ => {
            let (candidate, notes) = app::offline(command, &document, &args.edit_targets)?;
            warnings.extend(notes);
            candidate
        }
    };
    let mut changes = Vec::new();
    if !args.edit_targets.is_empty() {
        let authored = diff(&source, &candidate.to_string());
        if authored
            .lines()
            .any(|line| line.starts_with('-') && line.contains("${"))
        {
            warnings.push("Replacing a macro expression changes the shared source for every target, including targets outside this check.".into());
        }
        if args.edit_targets.len() > 1 {
            for &target in &args.edit_targets {
                let before = document.semantic(target)?;
                let after = candidate.semantic(target)?;
                let effect = diff(before.expanded_text(), after.expanded_text());
                changes.push(json!({"target":target.to_string(),"diff":effect}));
                if !effect.is_empty() {
                    let summary = effect
                        .lines()
                        .filter(|line| {
                            line.starts_with(['-', '+'])
                                && !line.starts_with("---")
                                && !line.starts_with("+++")
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    warnings.push(format!("Shared edit on {target}: {summary}"));
                }
            }
        }
    }
    let candidate = candidate.to_string();
    let changed = candidate != source;
    let finish = |mut out: ResultOutput| {
        out.warnings = warnings;
        if !changes.is_empty() {
            out.data["target_changes"] = json!(changes);
        }
        out
    };
    if args.stdout || stdin && !matches!(command, Operation::Format { .. }) {
        return Ok(finish(raw(
            candidate.clone(),
            json!({"candidate_config":candidate,"would_change":changed}),
        )));
    }
    if matches!(command, Operation::Format { check: true }) {
        return Ok(check(changed));
    }
    if !write {
        return Ok(finish(ResultOutput::new(
            diff(&source, &candidate),
            json!({"candidate_config":candidate,"would_change":changed}),
        )));
    }
    if changed {
        replace(path, original.unwrap(), &source, &candidate)?
    }
    Ok(finish(ResultOutput::new(
        if changed {
            "Updated config"
        } else {
            "Already current"
        },
        json!({"changed":changed}),
    )))
}

fn replace(path: &Path, original: File, before: &str, after: &str) -> Outcome<()> {
    let path = std::path::absolute(path)?;
    let canonical = path.canonicalize()?;
    let parent = canonical.parent().ok_or("missing parent directory")?;
    let meta = original.metadata()?;
    if canonical.starts_with("/boot")
        || canonical.starts_with("/efi")
        || parent.ancestors().any(|dir| {
            dir.ends_with(".state")
                || dir
                    .join("EFI/Bootsmith/.state")
                    .try_exists()
                    .unwrap_or(true)
        })
    {
        return Err(
            "possible deployed config. Use menu for live edits or config fmt --stdout".into(),
        );
    }
    if path.symlink_metadata()?.file_type().is_symlink() || meta.nlink() != 1 {
        return Err("refusing to replace a linked file".into());
    }
    let dir = File::open(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(after.as_bytes())?;
    let new = tmp.as_file().metadata()?;
    if new.uid() != meta.uid() || new.gid() != meta.gid() {
        return Err("cannot preserve file ownership".into());
    }
    tmp.as_file().set_permissions(meta.permissions())?;
    tmp.as_file().sync_all()?;
    original.lock()?;
    let now = path.symlink_metadata()?;
    if now.nlink() != 1
        || (meta.dev(), meta.ino()) != (now.dev(), now.ino())
        || path.canonicalize()? != canonical
        || fs::read(&canonical)? != before.as_bytes()
    {
        return Err(PublishError::StaleConfig.into());
    }
    tmp.persist(&canonical)?;
    dir.sync_all()?;
    Ok(())
}

/// A single unified hunk, retaining three context lines at either end.
pub fn diff(before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<_> = before.split_inclusive('\n').collect();
    let b: Vec<_> = after.split_inclusive('\n').collect();
    let prefix = a.iter().zip(&b).take_while(|(l, r)| l == r).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(l, r)| l == r)
        .count();
    let start = prefix.saturating_sub(3);
    let skip = suffix.saturating_sub(3);
    let range = |n: usize| format!("{},{}", start + usize::from(n != 0), n - start - skip);
    let mut out = format!(
        "--- active/limine.conf\n+++ candidate/limine.conf\n@@ -{} +{} @@\n",
        range(a.len()),
        range(b.len())
    );
    for (mark, lines) in [
        (' ', &a[start..prefix]),
        ('-', &a[prefix..a.len() - suffix]),
        ('+', &b[prefix..b.len() - suffix]),
        (' ', &a[a.len() - suffix..a.len() - skip]),
    ] {
        for line in lines {
            out.push(mark);
            out.push_str(line);
            if !line.ends_with('\n') {
                out.push_str("\n\\ No newline at end of file\n")
            }
        }
    }
    out
}

#[test]
fn standalone_replacement_rechecks_the_read_revision_and_rejects_links() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source");
    fs::write(&path, "before").unwrap();
    let file = File::open(&path).unwrap();
    fs::write(&path, "new edit").unwrap();
    assert!(
        replace(&path, file, "before", "candidate")
            .unwrap_err()
            .is::<PublishError>()
    );
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(replace(&link, File::open(&link).unwrap(), "new edit", "candidate").is_err());
    fs::hard_link(&path, dir.path().join("another")).unwrap();
    assert!(replace(&path, File::open(&path).unwrap(), "new edit", "candidate").is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), "new edit");
}
