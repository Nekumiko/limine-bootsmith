use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// Which source text a checksum edit may replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DigestSource {
    /// Change only literal checksum text.
    #[default]
    Literal,
    /// Replace the macro reference at this occurrence when it supplies the suffix.
    UseSite,
    /// Edit the macro definition and bind requests for every effective use it changes.
    SharedDefinition,
}

#[derive(Debug)]
struct Site {
    range: TextRange,
    replacement: Replacement,
    prefix: String,
    suffix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replacement {
    Suffix,
    Digits,
}

impl Site {
    fn new(range: TextRange, replacement: Replacement) -> Self {
        Self {
            range,
            replacement,
            prefix: String::new(),
            suffix: String::new(),
        }
    }

    fn same_edit(&self, other: &Self) -> bool {
        self.range == other.range
            && self.replacement == other.replacement
            && self.prefix == other.prefix
            && self.suffix == other.suffix
    }

    fn render(&self, digest: Option<Blake2bDigest>) -> String {
        let mut text = self.prefix.clone();
        if let Some(digest) = digest {
            if self.replacement == Replacement::Suffix {
                text.push('#');
            }
            text.push_str(&digest.to_string());
        }
        text.push_str(&self.suffix);
        text
    }
}

/// A selected locator that shares its snapshot text without retaining the CST.
#[derive(Debug, Clone)]
pub struct DetachedFile {
    text: Arc<String>,
    record: FileRecord,
}

impl DetachedFile {
    /// Purpose of the file in the menu.
    pub fn role(&self) -> FileRole {
        self.record.role
    }

    /// Resource, path and compression without the digest suffix.
    pub fn checksum_target(&self) -> ChecksumTarget<'_> {
        self.record
            .parsed
            .as_ref()
            .expect("validated locator")
            .locator(&self.text[indices(self.record.effective)])
    }
}

impl FileOccurrence<'_> {
    /// Retain the locator independently of the borrowed semantic view.
    pub fn detach(self) -> Result<DetachedFile, SemanticError> {
        self.checksum_target()?;
        Ok(DetachedFile {
            text: Arc::clone(&self.0.view.text),
            record: self.record().clone(),
        })
    }
}

/// A revision-bound checksum edit with one required value per effective occurrence.
/// The caller supplies digests in the order returned by [Self::files].
/// The plan does not open files. Revalidate the backing volume and bytes
/// before publishing a document that refers to them.
///
/// Re-parsing identical source creates a new revision. Prepare another
/// plan if that happens between selection and application.
///
/// ```
/// use limine_config::Document;
/// use limine_config::semantic::{DigestEdits, DigestSource, ValidationScope};
///
/// let text = "/Linux\nprotocol: linux\npath: boot():/linux\n";
/// let doc = Document::parse(text)?;
/// let target = "UEFI/x86-64/x86-64".parse()?;
/// let view = doc.semantic(target)?;
/// let selection: Vec<_> = view.files().collect();
/// let scope = ValidationScope::Single(target);
/// let plan = DigestEdits::prepare(&doc, &scope, &selection, DigestSource::Literal)?;
/// assert_eq!(plan.files().len(), 1);
/// plan.check_revision(&doc)?;
/// assert!(plan.check_revision(&Document::parse(text)?).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct DigestEdits {
    revision: u64,
    selection: DigestFields,
}

impl DigestEdits {
    /// Bind selected occurrences and affected uses to the current revision.
    pub fn prepare(
        current: &Document,
        scope: &ValidationScope,
        selection: &[FileOccurrence<'_>],
        source: DigestSource,
    ) -> Result<Self, SemanticEditError> {
        let authored = current.to_string();
        let selection = digest_fields(current, scope, selection, source, &authored)?;
        preflight(
            current,
            &authored,
            &selection.views,
            &selection.sites,
            &selection.fields,
        )?;
        Ok(Self {
            revision: current.revision,
            selection,
        })
    }

    /// Required digest inputs in the order expected by `apply`.
    pub fn files(&self) -> impl ExactSizeIterator<Item = FileOccurrence<'_>> {
        self.selection
            .fields
            .iter()
            .map(|field| self.selection.file(field))
    }

    /// Reject a snapshot other than the one used to prepare the edit.
    pub fn check_revision(&self, current: &Document) -> Result<(), SemanticEditError> {
        check_revision(current, self.revision)
    }

    /// Apply one digest per planned file in iteration order to the same revision.
    pub fn apply(
        &self,
        current: &Document,
        digests: &[Blake2bDigest],
    ) -> Result<Document, SemanticEditError> {
        self.check_revision(current)?;
        if digests.len() != self.selection.fields.len() {
            return Err(ValueError::Invalid("expected one digest per selected occurrence").into());
        }
        self.selection
            .apply(current, digests.iter().copied().map(Some))
    }
}

/// Applies a caller-supplied digest in a single boot environment or clears a
/// literal digest across a scope. Use a digest plan for verified shared writes.
pub fn edit_digest(
    current: &Document,
    scope: &ValidationScope,
    file: FileOccurrence<'_>,
    digest: Option<Blake2bDigest>,
) -> Result<Document, SemanticEditError> {
    update_digests(current, scope, &[file], digest)
}

/// Clears selected literal digest suffixes in one candidate edit.
pub fn clear_digests(
    current: &Document,
    scope: &ValidationScope,
    selection: &[FileOccurrence<'_>],
) -> Result<Document, SemanticEditError> {
    update_digests(current, scope, selection, None)
}

fn update_digests(
    current: &Document,
    scope: &ValidationScope,
    selection: &[FileOccurrence<'_>],
    digest: Option<Blake2bDigest>,
) -> Result<Document, SemanticEditError> {
    for &file in selection {
        check_revision(current, file.0.view.revision)?;
        scope.require_target(file.target())?;
    }
    if digest.is_some() && scope.targets().len() != 1 {
        return Err(conflict(
            scope.targets().iter().copied(),
            "shared digest writes require artifact evidence",
        ));
    }
    let authored = current.to_string();
    let selection = digest_fields(current, scope, selection, DigestSource::Literal, &authored)?;
    selection.apply(current, std::iter::repeat_n(digest, selection.fields.len()))
}

#[derive(Debug)]
struct Field {
    view: usize,
    option: usize,
    site: usize,
}

#[derive(Debug)]
struct DigestFields {
    views: Vec<SemanticConfig>,
    sites: Vec<Site>,
    fields: Vec<Field>,
}

impl DigestFields {
    fn file(&self, field: &Field) -> FileOccurrence<'_> {
        OptionOccurrence {
            view: &self.views[field.view],
            index: field.option,
            entry: None,
        }
        .file()
        .expect("selected effective file")
    }

    fn apply(
        &self,
        current: &Document,
        digests: impl Iterator<Item = Option<Blake2bDigest>>,
    ) -> Result<Document, SemanticEditError> {
        let mut per_site = vec![None; self.sites.len()];
        let mut affected = BTreeMap::new();
        for (field, digest) in self.fields.iter().zip(digests) {
            let file = self.file(field);
            if per_site[field.site].is_some_and(|existing| existing != digest) {
                let targets: BTreeSet<_> = self
                    .fields
                    .iter()
                    .filter(|item| item.site == field.site)
                    .map(|item| self.views[item.view].target)
                    .collect();
                return Err(conflict(
                    targets,
                    "the shared digest suffix requires different digests",
                ));
            }
            per_site[field.site] = Some(digest);
            affected.insert(
                (file.target(), file.0.record().line),
                (file.checksum_target()?, digest),
            );
        }
        let source = current.to_string();
        let candidate = patch_source(
            current,
            &source,
            self.sites
                .iter()
                .zip(per_site)
                .filter_map(|(site, digest)| {
                    let span = indices(site.range);
                    let replacement = site.render(digest?);
                    (!source[span.clone()].eq_ignore_ascii_case(&replacement))
                        .then_some((span, replacement))
                }),
        )?;
        validate_digest_candidate(&self.views, &candidate, &affected)?;
        Ok(candidate)
    }
}

fn preflight(
    current: &Document,
    authored: &str,
    views: &[SemanticConfig],
    sites: &[Site],
    fields: &[Field],
) -> Result<(), SemanticEditError> {
    if sites.is_empty() {
        return Ok(());
    }
    // Force a change even when an existing suffix already has the eventual
    // hash. This shows every effective use of a shared definition up front.
    let placeholder = (0_u64..)
        .map(|counter| {
            let mut bytes = [0; 64];
            bytes[..8].copy_from_slice(&counter.to_le_bytes());
            Blake2bDigest::from_bytes(bytes)
        })
        .find(|digest| {
            let text = digest.to_string();
            views
                .iter()
                .all(|view| !view.text.to_ascii_lowercase().contains(&text))
        })
        .expect("more digests than fit in the config");
    let candidate = patch_source(
        current,
        authored,
        sites
            .iter()
            .map(|site| (indices(site.range), site.render(Some(placeholder)))),
    )?;
    let mut affected = BTreeMap::new();
    for field in fields {
        let view = &views[field.view];
        let option = OptionOccurrence {
            view,
            index: field.option,
            entry: None,
        };
        let file = option.file().expect("selected file");
        affected.insert(
            (view.target, option.record().line),
            (file.checksum_target()?, Some(placeholder)),
        );
    }
    validate_digest_candidate(views, &candidate, &affected)
}

fn digest_fields(
    current: &Document,
    scope: &ValidationScope,
    selection: &[FileOccurrence<'_>],
    source: DigestSource,
    authored: &str,
) -> Result<DigestFields, SemanticEditError> {
    let mut sites: Vec<Site> = Vec::new();
    let mut selected_lines = BTreeSet::new();
    for &file in selection {
        check_revision(current, file.0.view.revision)?;
        scope.require_target(file.target())?;
        let site = writable(file, source, authored)?;
        selected_lines.insert(file.0.source_line());
        if !sites.iter().any(|other| other.same_edit(&site)) {
            sites.push(site);
        }
    }
    let views = scope.views(current)?;
    let mut sites_for_all = Vec::new();
    let mut affected = Vec::new();
    for (index, view) in views.iter().enumerate() {
        let mut found_lines = BTreeSet::new();
        for file in view.files() {
            let line = file.0.source_line();
            let site = if selected_lines.contains(&line) {
                found_lines.insert(line);
                Some(writable(file, source, authored)?)
            } else if source == DigestSource::SharedDefinition {
                writable(file, source, authored).ok()
            } else {
                None
            };
            let Some(site) = site else {
                continue;
            };
            if let Some(position) = sites.iter().position(|original| original.same_edit(&site)) {
                affected.push(Field {
                    view: index,
                    option: file.0.index,
                    site: position,
                });
                sites_for_all.push(position);
            } else if selected_lines.contains(&line) {
                return Err(conflict(
                    [view.target],
                    "the authored suffix differs across targets",
                ));
            }
        }
        if found_lines != selected_lines {
            return Err(conflict(
                [view.target],
                "cannot establish the selected file occurrence for this target",
            ));
        }
    }
    debug_assert!((0..sites.len()).all(|index| sites_for_all.contains(&index)));
    Ok(DigestFields {
        views,
        sites,
        fields: affected,
    })
}

fn writable(
    file: FileOccurrence<'_>,
    source: DigestSource,
    authored: &str,
) -> Result<Site, SemanticError> {
    let option = file.0;
    let record = option.record();
    let line = &option.view.lines[record.line];
    let ambiguous = || SemanticError {
        kind: SemanticErrorKind::AmbiguousSource,
        origin: file.origin(),
    };
    let parsed = file.parsed()?;
    if record.effective != record.value {
        return Err(ambiguous());
    }
    let Some((suffix, _)) = &parsed.suffix else {
        if record.value.end() != line.output.end() {
            return Err(ambiguous());
        }
        return Ok(Site::new(range(line.end, line.end), Replacement::Suffix));
    };
    let start = usize::from(record.value.start());
    let suffix = range(start + suffix.start, start + suffix.end);
    if let Some(literal) = option.view.origin(record.line, suffix).literal
        && !line
            .pieces
            .iter()
            .any(|piece| !piece.literal && suffix.contains_inclusive(piece.output.start()))
    {
        return Ok(Site::new(literal, Replacement::Suffix));
    }
    if source == DigestSource::Literal {
        return Err(ambiguous());
    }
    let digits = range(usize::from(suffix.start()) + 1, suffix.end().into());
    let piece = line
        .pieces
        .iter()
        .find(|piece| {
            !piece.literal
                && !piece.output.is_empty()
                && (piece.output.contains_range(suffix) || piece.output == digits)
        })
        .ok_or_else(ambiguous)?;
    let (part, replacement) = if piece.output.contains_range(suffix) {
        (suffix, Replacement::Suffix)
    } else {
        (digits, Replacement::Digits)
    };
    if source == DigestSource::UseSite {
        let mut site = Site::new(piece.source, replacement);
        site.prefix = option
            .view
            .slice(TextRange::new(piece.output.start(), part.start()))
            .into();
        site.suffix = option
            .view
            .slice(TextRange::new(part.end(), piece.output.end()))
            .into();
        Ok(site)
    } else {
        let definition = piece.definition.ok_or_else(ambiguous)?;
        let span = indices(definition);
        let text = authored[span.clone()].trim_matches([' ', '\t', '\r', '\n']);
        let offset = authored[span.clone()].find(text).ok_or_else(ambiguous)?;
        let close = crate::config::parser::definition(text).ok_or_else(ambiguous)?;
        let value = &text[close + 2..];
        if value != option.view.slice(piece.output) {
            return Err(ambiguous());
        }
        let start =
            span.start + offset + close + 2 + usize::from(part.start() - piece.output.start());
        Ok(Site::new(
            range(start, start + usize::from(part.len())),
            replacement,
        ))
    }
}

pub(super) fn patch_source(
    document: &Document,
    source: &str,
    patches: impl IntoIterator<Item = (Range<usize>, String)>,
) -> Result<Document, SemanticEditError> {
    let mut patches: Vec<_> = patches.into_iter().collect();
    patches.sort_by_key(|(span, _)| (span.start, span.end));
    let mut output = String::new();
    let mut cursor = 0;
    let mut last_start = None;
    for (span, replacement) in patches {
        if span.start < cursor
            || last_start == Some(span.start)
            || source.get(span.clone()).is_none()
        {
            return Err(crate::config::EditError::InvalidPlacement.into());
        }
        output.push_str(&source[cursor..span.start]);
        output.push_str(&replacement);
        last_start = Some(span.start);
        cursor = span.end;
    }
    output.push_str(&source[cursor..]);
    if output == source {
        Ok(document.clone())
    } else {
        Ok(Document::parse(&output)?)
    }
}

fn validate_digest_candidate(
    views: &[SemanticConfig],
    candidate: &Document,
    affected: &BTreeMap<(BootTarget, usize), (ChecksumTarget<'_>, Option<Blake2bDigest>)>,
) -> Result<(), SemanticEditError> {
    for old in views {
        let target = old.target;
        let new = candidate
            .semantic(target)
            .map_err(|error| SemanticEditError::Expansion { target, error })?;
        let invalid = || {
            conflict(
                [target],
                "the digest edit changes an unevidenced occurrence or the effective locator",
            )
        };
        if old.lines.len() != new.lines.len() {
            return Err(invalid());
        }
        let mut validated = BTreeSet::new();
        for file in new.files() {
            let line = file.0.record().line;
            if let Some(&(locator, digest)) = affected.get(&(target, line)) {
                let uri = file.strict()?.uri;
                if uri.checksum_target() != locator || uri.digest() != digest {
                    return Err(invalid());
                }
                validated.insert(line);
            }
        }
        for (index, (before, after)) in old.lines.iter().zip(&new.lines).enumerate() {
            if affected.contains_key(&(target, index)) {
                if !validated.contains(&index) {
                    return Err(invalid());
                }
            } else if old.slice(before.output) != new.slice(after.output) {
                return Err(invalid());
            }
        }
        if old
            .diagnostics
            .iter()
            .map(|err| err.diagnostic.kind)
            .ne(new.diagnostics.iter().map(|err| err.diagnostic.kind))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
