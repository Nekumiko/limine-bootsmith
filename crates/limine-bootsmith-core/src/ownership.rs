//! Authored boundaries of settings-generated declarations, including offline files.
use limine_config::{Document, semantic::EntryRef};
use std::ops::Range;
type Outcome<T> = Result<T, Box<dyn std::error::Error>>;
fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}
pub const BEGIN: &str = "# Begin Bootsmith settings entries";
pub const END: &str = "# End Bootsmith settings entries";
pub fn section(source: &str) -> Outcome<Option<Range<usize>>> {
    marker_range(source, BEGIN, END)
}

fn marker_range(source: &str, begin: &str, end: &str) -> Outcome<Option<Range<usize>>> {
    let mut section = None;
    let mut start = None;
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        match line.trim_end_matches(['\r', '\n']) {
            line_text if line_text == begin && section.is_none() && start.is_none() => {
                start = Some(offset)
            }
            line_text if line_text == end && start.is_some() => {
                section = Some(start.take().unwrap()..offset + line.len())
            }
            line_text if [begin, end].contains(&line_text.trim()) => {
                return Err(invalid("invalid Bootsmith section markers").into());
            }
            _ => {}
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err(invalid(if begin == BEGIN {
            "unterminated Bootsmith settings entries"
        } else {
            "unterminated Bootsmith global options"
        })
        .into());
    }
    Ok(section)
}

pub fn require_manual<'a>(document: &Document, entry: EntryRef<'a>) -> Outcome<EntryRef<'a>> {
    if section(&document.to_string())?
        .is_some_and(|range| range.contains(&entry.origin().line.start().into()))
    {
        return Err(invalid("edit the entry under [entries] in settings.toml").into());
    }
    Ok(entry)
}

/// A root insertion can land before the trailing comment that closes the
/// settings section. Keep that insertion outside the unchanged declarations.
pub fn protect_section(before: &Document, candidate: Document) -> Outcome<Document> {
    let before = before.to_string();
    let Some(previous) = section(&before)? else {
        return Ok(candidate);
    };
    let mut source = candidate.to_string();
    let current =
        section(&source)?.ok_or_else(|| invalid("the edit removed the settings entry markers"))?;
    let inner = |block: &str| {
        let start = block.find('\n').expect("section contains multiple lines") + 1;
        let end = block[..block.trim_end_matches(['\r', '\n']).len()]
            .rfind('\n')
            .expect("section contains an end line")
            + 1;
        start..end
    };
    let previous = &before[previous];
    let authored = previous[inner(previous)].trim_matches(['\r', '\n']);
    let block = &source[current.clone()];
    let body = inner(block);
    let Some((head, tail)) = block[body.clone()].split_once(authored) else {
        return Err(invalid("edit the entry under [entries] in settings.toml").into());
    };
    if head.trim().is_empty() && tail.trim().is_empty() {
        return Ok(candidate);
    }
    let line_end = if block[..body.start].ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut replacement = String::new();
    if !head.trim().is_empty() {
        replacement.push_str(head);
        if !head.ends_with('\n') {
            replacement.push_str(line_end);
        }
    }
    replacement.push_str(previous);
    if !tail.trim().is_empty() {
        if !previous.ends_with('\n') {
            replacement.push_str(line_end);
        }
        replacement.push_str(tail.trim_start_matches(['\r', '\n']));
    }
    source.replace_range(current, &replacement);
    Ok(Document::parse(&source)?)
}

/// Retain settings declarations byte-for-byte, also when formatting offline.
pub fn format(
    document: &Document,
    targets: &[limine_config::semantic::BootTarget],
) -> Outcome<Document> {
    let source = document.to_string();
    let protected = generated_ranges(&source)?;
    let result = document.formatted(targets, &protected)?;
    verify_section(document, &result)?;
    Ok(result)
}
pub fn verify_section(before: &Document, after: &Document) -> Outcome<()> {
    let before = before.to_string();
    let after = after.to_string();
    // Appending a root entry may have to terminate the closing marker at EOF.
    let old = section(&before)?.map(|r| &before[r]);
    let new = section(&after)?.map(|r| &after[r]);
    let terminated = old.zip(new).is_some_and(|(a, b)| {
        !a.ends_with('\n') && matches!(b.strip_prefix(a), Some("\n" | "\r\n"))
    });
    if old != new && !terminated {
        return Err(invalid("edit the entry under [entries] in settings.toml").into());
    }
    Ok(())
}

/// Keep both sets of generated declarations opaque. They must not overlap.
pub fn generated_ranges(source: &str) -> Outcome<Vec<Range<usize>>> {
    use crate::deployment::{MANAGED_GLOBALS_END, MANAGED_GLOBALS_START};
    let entries = section(source)?;
    let globals = marker_range(source, MANAGED_GLOBALS_START, MANAGED_GLOBALS_END)?;
    if let (Some(a), Some(b)) = (&entries, &globals)
        && a.start < b.end
        && b.start < a.end
    {
        return Err(invalid("overlapping Bootsmith sections").into());
    }
    Ok(entries.into_iter().chain(globals).collect())
}
