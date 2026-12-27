use std::fmt;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::Duration;

use super::*;

const MAX_MENU_PATH: usize = 1023;
const MAX_TIMEOUT_MS: u64 = 9_999_000;

/// Slash-separated titles with backslash escaping and optional duplicate indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuPath(Vec<PathComponent>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathComponent {
    name: String,
    duplicate: u64,
}

impl FromStr for MenuPath {
    type Err = ValueError;

    fn from_str(mut text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() || text.contains(['\n', '\r', '\0']) || text.len() > MAX_MENU_PATH {
            return Err(ValueError::Invalid("menu path"));
        }
        let mut parts = Vec::new();
        while !text.is_empty() {
            let mut chars = text.char_indices().peekable();
            let mut name = String::new();
            let mut duplicate = 0;
            let mut next = text.len();
            while let Some((index, c)) = chars.next() {
                match c {
                    '/' => {
                        next = index + 1;
                        break;
                    }
                    '\\' => name.push(chars.next().map_or(c, |(_, escape)| escape)),
                    '#' => {
                        let tail = &text[index + 1..];
                        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
                        if digits > 0 && (digits == tail.len() || tail.as_bytes()[digits] == b'/') {
                            duplicate = tail[..digits].parse().unwrap_or(u64::MAX);
                            next = (index + 2 + digits).min(text.len());
                            break;
                        }
                        name.push(c);
                    }
                    _ => name.push(c),
                }
            }
            parts.push(PathComponent { name, duplicate });
            text = &text[next..];
        }
        Ok(Self(parts))
    }
}

impl fmt::Display for MenuPath {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, part) in self.0.iter().enumerate() {
            if index != 0 {
                out.write_str("/")?;
            }
            for c in part.name.chars() {
                if matches!(c, '\\' | '/' | '#') {
                    out.write_str("\\")?;
                }
                write!(out, "{c}")?;
            }
            // An empty final component would otherwise be read as a trailing separator.
            if part.duplicate != 0 || part.name.is_empty() {
                write!(out, "#{}", part.duplicate)?;
            }
        }
        Ok(())
    }
}

/// A one-based row number or a path through menu titles.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DefaultEntrySelector {
    /// Count from one in the displayed menu.
    VisibleRow(NonZeroUsize),
    /// Traverse entries by escaped title.
    Path(MenuPath),
}

impl FromStr for DefaultEntrySelector {
    type Err = ValueError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.bytes().all(|byte| byte.is_ascii_digit()) {
            return text
                .parse()
                .map(Self::VisibleRow)
                .map_err(|_| ValueError::Invalid("visible menu row"));
        }
        text.parse().map(Self::Path)
    }
}

impl fmt::Display for DefaultEntrySelector {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VisibleRow(row) => row.fmt(out),
            Self::Path(path) => {
                let text = path.to_string();
                if text.bytes().all(|byte| byte.is_ascii_digit()) {
                    write!(out, "{text}#0")
                } else {
                    out.write_str(&text)
                }
            }
        }
    }
}

/// Resolution of the configured default for this target.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DefaultEntry<'a> {
    /// No explicit default is configured.
    Absent,
    /// The selector identified an entry in this view.
    Resolved {
        /// Configured row or path with its source.
        selector: Resolved<DefaultEntrySelector>,
        /// Selected entry in this view.
        entry: EntryRef<'a>,
    },
    /// The written selector could not be resolved.
    Unresolved {
        /// The untruncated effective option text. See `origin` for the written line.
        value: &'a str,
        /// Authored location of the unresolved selector.
        origin: Origin,
        /// Reported problem in the expanded view.
        diagnostic: Option<SemanticError>,
    },
}

/// How a menu edit handles the selected entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DefaultPolicy {
    /// Keep the selected entry across structural changes.
    #[default]
    Preserve,
    /// Allow an existing selector to identify a different entry.
    AllowChange,
    /// Set a specific selector in the resulting menu.
    Select(DefaultEntrySelector),
    /// Remove the explicit value.
    Clear,
}

/// Countdown before automatic boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Timeout {
    /// Wait indefinitely for user input.
    Disabled,
    /// Start the selected entry after this duration.
    Delay(Duration),
}

impl FromStr for Timeout {
    type Err = ValueError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "no" {
            return Ok(Self::Disabled);
        }
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        if text.is_empty()
            || (whole.is_empty() && fraction.is_empty())
            || whole
                .bytes()
                .chain(fraction.bytes())
                .any(|byte| !byte.is_ascii_digit())
            || fraction.len() > 3
        {
            return Err(ValueError::Invalid("timeout"));
        }
        let value = read_timeout(text);
        if whole
            .parse::<u64>()
            .unwrap_or(u64::from(!whole.is_empty()) * u64::MAX)
            > 9999
            || (whole.parse::<u64>() == Ok(9999) && fraction.bytes().any(|byte| byte != b'0'))
        {
            return Err(ValueError::Invalid("timeout exceeds 9999 seconds"));
        }
        Ok(value)
    }
}

pub(super) fn read_timeout(text: &str) -> Timeout {
    if text == "no" {
        return Timeout::Disabled;
    }
    let mut bytes = text.bytes().peekable();
    let mut seconds = 0_u64;
    while let Some(digit) = bytes.next_if(u8::is_ascii_digit) {
        seconds = (seconds * 10 + u64::from(digit - b'0')).min(10_000);
    }
    let mut millis = 0;
    if bytes.next_if_eq(&b'.').is_some() {
        let mut multiplier = 100;
        while let Some(digit) = bytes.next_if(u8::is_ascii_digit) {
            if multiplier != 0 {
                millis += u64::from(digit - b'0') * multiplier;
                multiplier /= 10;
            } else if digit != b'0' && millis < 999 {
                millis += 1;
            }
        }
    }
    Timeout::Delay(Duration::from_millis(
        (seconds * 1000 + millis).min(MAX_TIMEOUT_MS),
    ))
}

impl fmt::Display for Timeout {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => out.write_str("no"),
            Self::Delay(value) if value.subsec_millis() == 0 => write!(out, "{}", value.as_secs()),
            Self::Delay(value) => write!(out, "{}.{:03}", value.as_secs(), value.subsec_millis()),
        }
    }
}

impl SemanticConfig {
    /// Read the effective countdown setting.
    pub fn timeout(&self) -> Result<Option<Resolved<Timeout>>, SemanticError> {
        resolve_text(self.global(&["timeout"])).map(|timeout| {
            timeout.map(|resolved| Resolved {
                value: read_timeout(resolved.value),
                origin: resolved.origin,
            })
        })
    }

    /// Iterate displayed rows in order, accounting for collapsed directories.
    pub fn visible_rows(&self) -> impl Iterator<Item = Result<EntryRef<'_>, SemanticError>> {
        let mut index = 0;
        std::iter::from_fn(move || {
            while index < self.entries.len() {
                let entry = EntryRef { view: self, index };
                match entry.visible() {
                    Ok(false) => index = entry.record().end,
                    Ok(true) => {
                        index = if entry.expanded() {
                            index + 1
                        } else {
                            entry.record().end
                        };
                        return Some(Ok(entry));
                    }
                    Err(error) => {
                        index = entry.record().end;
                        return Some(Err(error));
                    }
                }
            }
            None
        })
    }

    /// Resolve a selector and exclude directories.
    pub fn select_entry(
        &self,
        selector: &DefaultEntrySelector,
    ) -> Result<Option<EntryRef<'_>>, SemanticError> {
        Ok(self
            .lookup_entry(selector)?
            .filter(|entry| !entry.is_directory()))
    }

    /// Resolve a selector including directory entries.
    pub fn lookup_entry(
        &self,
        selector: &DefaultEntrySelector,
    ) -> Result<Option<EntryRef<'_>>, SemanticError> {
        Ok(match selector {
            DefaultEntrySelector::VisibleRow(row) => {
                let mut entries = self.visible_rows();
                let mut found = None;
                for _ in 0..row.get() {
                    found = entries.next().transpose()?;
                    if found.is_none() {
                        break;
                    }
                }
                found
            }
            DefaultEntrySelector::Path(path) => {
                let mut found = None;
                for component in &path.0 {
                    let mut duplicate = 0;
                    let mut matched = None;
                    for entry in self.children(found) {
                        if entry.visible()? && entry.title() == component.name {
                            if duplicate == component.duplicate {
                                matched = Some(entry.index);
                                break;
                            }
                            duplicate += 1;
                        }
                    }
                    let Some(index) = matched else {
                        return Ok(None);
                    };
                    found = Some(index);
                }
                found.map(|index| EntryRef { view: self, index })
            }
        })
    }

    pub(in crate::config) fn configured_selector(
        &self,
        option: OptionOccurrence<'_>,
    ) -> Result<Option<DefaultEntrySelector>, SemanticError> {
        let bytes = option.effective_bytes();
        let size_t = |value: u64| match self.target().loader() {
            Architecture::Ia32 => u64::from(value as u32),
            _ => value,
        };
        if bytes.iter().all(u8::is_ascii_digit) {
            let (index, _) = read_unsigned(bytes, 10);
            let row = usize::try_from(size_t(index))
                .ok()
                .and_then(NonZeroUsize::new);
            return Ok(row.map(DefaultEntrySelector::VisibleRow));
        }

        let bytes = &bytes[..bytes.len().min(MAX_MENU_PATH)];
        let text = std::str::from_utf8(bytes).map_err(|_| SemanticError {
            kind: SemanticErrorKind::Value(ValueError::Invalid("menu path cutoff splits UTF-8")),
            origin: option.value_origin(0..bytes.len()),
        })?;
        let Ok(mut path) = text.parse::<MenuPath>() else {
            return Ok(None);
        };
        for component in &mut path.0 {
            component.duplicate = size_t(component.duplicate);
        }
        Ok(Some(DefaultEntrySelector::Path(path)))
    }

    /// Resolve an explicit boot entry. A selector pointing to a directory is unresolved.
    pub fn default_entry(&self) -> DefaultEntry<'_> {
        self.resolve_default(false)
    }

    /// Resolve the configured menu row, including a directory. When the option is
    /// absent the first visible row is the implicit selection.
    pub fn default_row(&self) -> DefaultEntry<'_> {
        self.resolve_default(true)
    }

    fn resolve_default(&self, directories: bool) -> DefaultEntry<'_> {
        let Some(option) = self.global(&["default_entry"]) else {
            return DefaultEntry::Absent;
        };
        let origin = option.origin();
        let selection = self.configured_selector(option).and_then(|selector| {
            let Some(selector) = selector else {
                return Ok(None);
            };
            Ok(self
                .lookup_entry(&selector)?
                .filter(|entry| directories || !entry.is_directory())
                .map(|entry| (selector, entry)))
        });
        match selection {
            Ok(Some((value, entry))) => DefaultEntry::Resolved {
                selector: Resolved { value, origin },
                entry,
            },
            other => DefaultEntry::Unresolved {
                value: option.expanded_value(),
                origin,
                diagnostic: other.err(),
            },
        }
    }

    /// Countdown used by the loader, including the default and any numeric coercion.
    pub fn autoboot_timeout(&self) -> Timeout {
        self.global(&["timeout"])
            .map_or(Timeout::Delay(Duration::from_secs(5)), |option| {
                // Limine consumes the ASCII prefix even if the cutoff divides a
                // multibyte character. Trim only the invalid trailing bytes.
                let bytes = option.effective_bytes();
                let text = std::str::from_utf8(bytes)
                    .unwrap_or_else(|error| &option.expanded_value()[..error.valid_up_to()]);
                read_timeout(text)
            })
    }

    /// Compute selectors for the entire authored menu in traversal order.
    /// Hidden or unresolvable entries have no selector.
    pub fn entry_selectors(
        &self,
    ) -> impl Iterator<Item = (EntryRef<'_>, Option<DefaultEntrySelector>)> {
        let mut selectors = vec![None; self.entries.len()];
        self.collect_selectors(None, &mut Vec::new(), &mut selectors);
        self.entries().zip(selectors)
    }

    fn collect_selectors(
        &self,
        parent: Option<usize>,
        components: &mut Vec<PathComponent>,
        selectors: &mut [Option<DefaultEntrySelector>],
    ) {
        let mut ordinals = HashMap::new();
        for entry in self.children(parent) {
            match entry.visible() {
                Ok(true) => {}
                Ok(false) => continue,
                // Path lookup stops at an ambiguous visibility result on this level.
                Err(_) => break,
            }
            let ordinal = ordinals.entry(entry.title()).or_insert(0_u64);
            let name = entry.title();
            if name.len() <= MAX_MENU_PATH {
                components.push(PathComponent {
                    name: name.into(),
                    duplicate: *ordinal,
                });
                let selector = DefaultEntrySelector::Path(MenuPath(components.clone()));
                if selector.to_string().len() <= MAX_MENU_PATH {
                    selectors[entry.index] = Some(selector);
                    self.collect_selectors(Some(entry.index), components, selectors);
                }
                components.pop();
            }
            *ordinal += 1;
        }
    }

    /// Construct an escaped path for an entry in this view.
    pub fn path_for(&self, entry: EntryRef<'_>) -> Result<DefaultEntrySelector, SemanticEditError> {
        if !std::ptr::eq(self, entry.view) {
            return Err(SemanticEditError::StaleRevision);
        }
        let mut parts = Vec::new();
        let mut current = Some(entry);
        while let Some(entry) = current {
            let parent = entry.parent();
            let mut duplicate = 0;
            for sibling in self
                .children(parent.map(|parent| parent.index))
                .take_while(|sibling| sibling.index != entry.index)
            {
                if sibling.title() == entry.title() && sibling.visible()? {
                    duplicate += 1;
                }
            }
            parts.push(PathComponent {
                name: entry.title().into(),
                duplicate,
            });
            current = parent;
        }
        parts.reverse();
        let selector = DefaultEntrySelector::Path(MenuPath(parts));
        if selector.to_string().len() > MAX_MENU_PATH {
            return Err(ValueError::Invalid("menu path exceeds 1023 bytes").into());
        }
        Ok(selector)
    }
}

/// A module path paired with its optional argument.
#[derive(Debug, Clone, Copy)]
pub struct ModuleRef<'a> {
    path: FileOccurrence<'a>,
    argument: Option<OptionOccurrence<'a>>,
}

impl<'a> ModuleRef<'a> {
    /// File occurrence paired with this module argument.
    pub fn path(self) -> FileOccurrence<'a> {
        self.path
    }
    /// Option carrying the module's arguments if present.
    pub fn argument_occurrence(self) -> Option<OptionOccurrence<'a>> {
        self.argument
    }
    /// Read the associated argument text.
    pub fn argument(self) -> Result<Option<Resolved<&'a str>>, SemanticError> {
        resolve_text(self.argument)
    }
}

impl<'a> EntryRef<'a> {
    /// Iterate modules and their paired arguments in load order.
    pub fn modules(self) -> impl Iterator<Item = ModuleRef<'a>> {
        let kind = self.kind();
        let mut options = self.options().peekable();
        std::iter::from_fn(move || {
            let path = options.find_map(|option| {
                option
                    .file()
                    .filter(|file| matches!(file.role(), FileRole::Module | FileRole::Initrd))
            })?;
            let mut primary = None;
            let mut alias = None;
            while let Some(&next) = options.peek() {
                if next.key().eq_ignore_ascii_case("module_path") {
                    break;
                }
                options.next();
                if next.key().eq_ignore_ascii_case("module_string") {
                    primary.get_or_insert(next);
                } else if next.key().eq_ignore_ascii_case("module_cmdline") {
                    alias.get_or_insert(next);
                }
            }
            let argument = match kind {
                EntryKind::Limine => primary.or(alias),
                EntryKind::Multiboot1 | EntryKind::Multiboot2 => primary,
                _ => None,
            };
            Some(ModuleRef { path, argument })
        })
    }
}
