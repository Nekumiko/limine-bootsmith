use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use limine_bootsmith::{
    config::{
        Document,
        semantic::{Compression, DefaultEntrySelector, FileRole, Timeout, ValidationScope},
    },
    deployment::{
        ConfiguredAssetRole, DISPLACED_GLOBAL as DISPLACED, DiskResolver,
        MANAGED_GLOBALS_END as END, MANAGED_GLOBALS_START as BEGIN, StagedArtifact,
    },
};
use serde::Deserialize;

use super::{
    Outcome,
    assets::{AssetLocation, AssetSource, HostFile, NamedAssets, required_reference, validate_dtb},
};

#[derive(Default, Deserialize)]
pub(super) struct LimineSettings {
    #[serde(skip)]
    directory: PathBuf,
    #[serde(flatten)]
    options: BTreeMap<String, toml::Value>,
}

struct GlobalValues {
    literals: BTreeMap<String, Vec<String>>,
    files: BTreeMap<String, Vec<AssetSource>>,
}

pub(super) struct GlobalPlan {
    pub document: Document,
    pub artifacts: Vec<StagedArtifact>,
    pub warnings: Vec<String>,
}

impl LimineSettings {
    pub fn absolutize(&mut self, base: &Path) {
        self.directory = base.into();
    }

    pub fn manages_default(&self) -> bool {
        self.options
            .keys()
            .any(|key| key.eq_ignore_ascii_case("default_entry"))
    }

    pub fn validate(&self, assets: &NamedAssets) -> Outcome<()> {
        self.values(assets)?;
        Ok(())
    }

    fn values(&self, assets: &NamedAssets) -> Outcome<GlobalValues> {
        let mut options = BTreeMap::new();
        let mut files = BTreeMap::new();
        for (raw, value) in &self.options {
            let key = canonical_key(raw);
            if key == "files" {
                return Err(invalid(
                    "set wallpaper and term_font directly in [limine] instead of [limine.files]",
                ));
            }
            if matches!(key.as_str(), "wallpaper" | "term_font" | "global_dtb") {
                let paths: Vec<&toml::Value> = match value {
                    toml::Value::Array(paths) if key == "wallpaper" && !paths.is_empty() => {
                        paths.iter().collect()
                    }
                    _ => vec![value],
                };
                let paths = paths
                    .into_iter()
                    .map(|value| {
                        let text = value.as_str().ok_or_else(|| {
                            invalid(format!(
                                "limine.{raw} requires a file path, URI, or asset:name"
                            ))
                        })?;
                        let macro_reference =
                            text.starts_with("${") && !text.contains(['\n', '\r', '\0']);
                        let mut source: AssetSource = if macro_reference {
                            AssetSource::Uri(text.into())
                        } else {
                            text.parse()
                                .map_err(|error| invalid(format!("limine.{raw}: {error}")))?
                        };
                        source.absolutize(&self.directory);
                        source
                            .resolve(assets)
                            .cloned()
                            .map_err(|error| invalid(format!("limine.{raw}: {error}")))
                    })
                    .collect::<Outcome<Vec<_>>>()?;
                if files.insert(key.clone(), paths).is_some() {
                    return Err(invalid(format!("duplicate Limine option {raw}")));
                }
                options.insert(key, Vec::new());
                continue;
            }
            if key.is_empty()
                || !key.as_bytes()[0].is_ascii_alphabetic()
                || key
                    .bytes()
                    .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'_')
                || matches!(
                    key.as_str(),
                    "protocol"
                        | "cmdline"
                        | "kernel_cmdline"
                        | "path"
                        | "kernel_path"
                        | "image_path"
                        | "module_path"
                        | "module_cmdline"
                        | "module_string"
                        | "dtb_path"
                        | "if_fw_type"
                        | "if_arch"
                        | "if_loader_arch"
                        | "comment"
                        | "bootsmith_recovery_addon"
                        | "entry"
                        | "drive"
                        | "partition"
                        | "gpt_guid"
                        | "gpt_uuid"
                        | "mbr_id"
                        | "randomise_hhdm_base"
                        | "randomize_hhdm_base"
                )
            {
                return Err(invalid(format!("{raw:?} is not a Limine global option")));
            }
            let values = match value {
                toml::Value::String(value) => vec![value.clone()],
                toml::Value::Integer(value) => vec![value.to_string()],
                toml::Value::Boolean(value) => vec![if *value { "yes" } else { "no" }.into()],
                _ => {
                    return Err(invalid(format!(
                        "invalid value for limine.{raw}; quote Limine-specific values"
                    )));
                }
            };
            for value in &values {
                if value.len() > limine_bootsmith::config::semantic::MAX_OPTION_BYTES
                    || value.contains(['\n', '\r', '\0'])
                {
                    return Err(invalid(format!("invalid value for limine.{raw}")));
                }
                // Validate concrete values now, and expanded values against the boot targets later.
                if !value.contains("${") {
                    match key.as_str() {
                        "timeout" => {
                            value.parse::<Timeout>()?;
                        }
                        "default_entry" => {
                            value.parse::<DefaultEntrySelector>()?;
                        }
                        _ => {}
                    }
                }
            }
            if options.insert(key, values).is_some() {
                return Err(invalid(format!("duplicate Limine option {raw}")));
            }
        }
        Ok(GlobalValues {
            literals: options,
            files,
        })
    }

    pub fn apply(
        &self,
        document: &Document,
        location: AssetLocation<'_>,
        assets: &NamedAssets,
        resolver: Option<&DiskResolver>,
    ) -> Outcome<GlobalPlan> {
        let GlobalValues {
            literals: values,
            files,
        } = self.values(assets)?;
        let scope = location.scope;
        let direct_dtb = matches!(
            files.get("global_dtb").and_then(|sources| sources.first()),
            Some(AssetSource::Uri(_))
        );
        let source = document.to_string();
        let base = remove_generated(&source, &values)?;
        let base = displace(&base, scope, &values)?;
        let newline = if source
            .split_inclusive('\n')
            .next()
            .is_some_and(|line| line.ends_with("\r\n"))
        {
            "\r\n"
        } else {
            "\n"
        };
        let mut result = GlobalPlan {
            document: document.clone(),
            artifacts: Vec::new(),
            warnings: Vec::new(),
        };
        if values.is_empty() {
            result.document = Document::parse(&base)?;
            return Ok(result);
        }

        let font_layout = if files.contains_key("term_font") {
            font_layout(scope, &base, &values).unwrap_or(None)
        } else {
            None
        };
        let mut lines = vec![BEGIN.to_owned()];
        for (key, settings) in values {
            lines.extend(settings.into_iter().map(|value| format!("{key}: {value}")));
            let Some(sources) = files.get(&key) else {
                continue;
            };
            let role = match key.as_str() {
                "wallpaper" => ConfiguredAssetRole::Wallpaper,
                "term_font" => ConfiguredAssetRole::Font,
                _ => ConfiguredAssetRole::DeviceTree,
            };
            let format = |path: &Path| match role {
                ConfiguredAssetRole::Wallpaper => wallpaper_format(path).map(Some),
                ConfiguredAssetRole::Font => validate_font(path, font_layout).map(|()| None),
                _ => validate_dtb(path, Compression::None).map(|()| None),
            };
            for input in sources {
                let AssetSource::Host(origin) = input else {
                    if let AssetSource::Uri(uri) = input {
                        lines.push(format!("{key}: {uri}"));
                    }
                    continue;
                };
                let staged = location
                    .host_file(origin, role)
                    .and_then(|file| match file {
                        HostFile::Source(path) => format(&path)
                            .and_then(|extension| {
                                location.stage(&path, origin, role, extension, &result.artifacts)
                            })
                            .map(|artifact| {
                                let uri = artifact.uri();
                                result.artifacts.push(artifact);
                                uri
                            })
                            .and_then(|uri| Ok(uri?)),
                        HostFile::Deployed(uri, path) => format(&path).map(|_| {
                            result.warnings.push(format!(
                                "{key} {} is missing; using the deployed copy",
                                origin.display()
                            ));
                            uri
                        }),
                        HostFile::Missing => {
                            Err(invalid(format!("{} is unavailable", origin.display())))
                        }
                    });
                match staged {
                    Ok(uri) => lines.push(format!("{key}: {uri}")),
                    Err(error) if role != ConfiguredAssetRole::DeviceTree => {
                        result.warnings.push(format!(
                            "{key} {}: {error}. using Limine's default if no other decoration is available",
                            origin.display()
                        ));
                    }
                    Err(error) => return Err(invalid(format!("limine.{key}: {error}"))),
                }
            }
        }
        lines.push(END.into());
        let candidate = format!("{}{newline}{base}", lines.join(newline));
        result.document = Document::parse(&candidate)?;
        for &target in scope.targets() {
            let view = result.document.semantic(target)?;
            if direct_dtb && let Some(resolver) = resolver {
                for file in view
                    .global_files()
                    .filter(|file| file.role() == FileRole::DeviceTree)
                {
                    let uri = file.strict()?.uri().to_owned()?;
                    validate_dtb(
                        &required_reference(resolver, target, &uri)?,
                        uri.compression(),
                    )?;
                }
            }
            if self
                .options
                .keys()
                .any(|key| key.eq_ignore_ascii_case("timeout"))
            {
                for option in view
                    .globals()
                    .filter(|option| option.key().eq_ignore_ascii_case("timeout"))
                {
                    option.text()?.parse::<Timeout>()?;
                }
            }
        }
        Ok(result)
    }
}

fn canonical_key(key: &str) -> String {
    let lowercase = key.to_ascii_lowercase();
    match lowercase.as_str() {
        "randomize_memory" => "randomise_memory".into(),
        "interface_branding_color" => "interface_branding_colour".into(),
        "interface_help_color" => "interface_help_colour".into(),
        "interface_help_color_bright" => "interface_help_colour_bright".into(),
        _ => lowercase,
    }
}

fn remove_generated(source: &str, values: &BTreeMap<String, Vec<String>>) -> Outcome<String> {
    let mut result = String::new();
    let mut managed = false;
    for line in source.split_inclusive('\n') {
        match line.trim_end_matches(['\n', '\r']) {
            BEGIN if !managed => managed = true,
            END if managed => managed = false,
            BEGIN | END => return Err(invalid("invalid Bootsmith global options markers")),
            _ if managed => {}
            _ => {
                if let Some((key, original)) = line
                    .strip_prefix(DISPLACED)
                    .and_then(|line| line.split_once(' '))
                    && !values.contains_key(key)
                {
                    result.push_str(original);
                } else {
                    result.push_str(line);
                }
            }
        }
    }
    if managed {
        return Err(invalid("unterminated Bootsmith global options"));
    }
    Ok(result)
}

fn displace(
    source: &str,
    scope: &ValidationScope,
    values: &BTreeMap<String, Vec<String>>,
) -> Outcome<String> {
    if values.is_empty() {
        return Ok(source.into());
    }
    let document = Document::parse(source)?;
    let mut keys = BTreeMap::new();
    let mut local = BTreeSet::new();
    for &target in scope.targets() {
        let view = document.semantic(target)?;
        for option in view.globals() {
            let key = canonical_key(option.key());
            let start: usize = option.origin().line.start().into();
            if let Some(previous) = keys.insert(start, key.clone())
                && previous != key
                && (values.contains_key(&key) || values.contains_key(&previous))
            {
                return Err(invalid(format!(
                    "global {key} expands differently across boot targets"
                )));
            }
        }
        for entry in view.entries() {
            local.insert(usize::from(entry.origin().line.start()));
            local.extend(
                entry
                    .options()
                    .map(|option| usize::from(option.origin().line.start())),
            );
        }
    }
    let mut result = String::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        if let Some(key) = keys.get(&offset).filter(|key| values.contains_key(*key)) {
            if local.contains(&offset)
                || line
                    .split_once(':')
                    .is_none_or(|(raw, _)| canonical_key(raw.trim()) != *key)
            {
                return Err(invalid(format!(
                    "cannot take ownership of macro-generated global {key}"
                )));
            }
            result.push_str(DISPLACED);
            result.push_str(key);
            result.push(' ');
        }
        result.push_str(line);
        offset += line.len();
    }
    Ok(result)
}

fn wallpaper_format(path: &Path) -> Outcome<&'static str> {
    if !path.metadata()?.is_file() {
        return Err(invalid("wallpaper source must be a regular file"));
    }
    let mut file = File::open(path)?;
    let mut head = [0; 33];
    let length = file.metadata()?.len();
    let head_len = usize::try_from(length.min(head.len() as u64))?;
    file.read_exact(&mut head[..head_len])?;
    let ends_with = |file: &mut File, expected: &[u8]| -> io::Result<bool> {
        let start = length
            .checked_sub(expected.len() as u64)
            .ok_or_else(|| io::Error::other("wallpaper is truncated"))?;
        let mut suffix = [0; 12];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut suffix[..expected.len()])?;
        Ok(&suffix[..expected.len()] == expected)
    };
    let number =
        |bytes: &[u8]| u32::from_be_bytes(bytes.try_into().expect("four-byte image field"));
    if head.starts_with(b"\x89PNG\r\n\x1a\n")
        && length > 45
        && number(&head[8..12]) == 13
        && &head[12..16] == b"IHDR"
        && number(&head[16..20]) != 0
        && number(&head[20..24]) != 0
        && ends_with(&mut file, b"\0\0\0\0IEND\xaeB`\x82")?
    {
        return Ok("png");
    }
    if head.starts_with(b"\xff\xd8\xff") && length > 12 && ends_with(&mut file, b"\xff\xd9")? {
        return Ok("jpg");
    }
    if head.starts_with(b"BM") && length > 26 {
        let pixels = u32::from_le_bytes(head[10..14].try_into().expect("BMP pixel offset"));
        let header = u32::from_le_bytes(head[14..18].try_into().expect("BMP header size"));
        if (header == 12 || header >= 40)
            && pixels >= header.saturating_add(14)
            && u64::from(pixels) < length
        {
            return Ok("bmp");
        }
    }
    if head.starts_with(b"qoif")
        && length > 22
        && number(&head[4..8]) != 0
        && number(&head[8..12]) != 0
        && matches!(head[12], 3 | 4)
        && head[13] <= 1
        && ends_with(&mut file, b"\0\0\0\0\0\0\0\x01")?
    {
        return Ok("qoi");
    }
    Err(invalid(
        "expected a complete BMP, PNG, JPEG, or QOI wallpaper",
    ))
}

fn font_layout(
    scope: &ValidationScope,
    source: &str,
    values: &BTreeMap<String, Vec<String>>,
) -> Outcome<Option<u64>> {
    let explicit = values
        .get("term_font_size")
        .into_iter()
        .flatten()
        .map(|value| format!("term_font_size: {value}\n"))
        .collect::<String>();
    let document = Document::parse(&format!("{explicit}{source}"))?;
    let mut sizes = BTreeSet::new();
    for &target in scope.targets() {
        let view = document.semantic(target)?;
        let setting = view
            .globals()
            .find(|option| option.key().eq_ignore_ascii_case("term_font_size"));
        let size = match setting {
            None => Some(16),
            Some(option) => option
                .text()?
                .strip_prefix("8x")
                .and_then(|height| height.parse::<u64>().ok())
                .filter(|height| *height > 0),
        };
        sizes.insert(size);
    }
    Ok((sizes.len() == 1)
        .then(|| sizes.first().copied().flatten())
        .flatten())
}

fn validate_font(path: &Path, layout: Option<u64>) -> Outcome<()> {
    let bytes = path.metadata()?.len();
    if layout.and_then(|height| height.checked_mul(256)) != Some(bytes) {
        return Err(invalid(
            "font must contain 256 glyphs and match term_font_size",
        ));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Box<dyn std::error::Error> {
    io::Error::new(io::ErrorKind::InvalidInput, message.into()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_bootsmith::deployment::LockedConfig;

    fn test_location<'a>(
        boot: &'a Path,
        config: &'a Path,
        scope: &'a ValidationScope,
        lock: Option<&'a LockedConfig>,
    ) -> AssetLocation<'a> {
        AssetLocation {
            day: limine_bootsmith::deployment::layout::Day::now(),
            boot,
            config,
            scope,
            lock,
            enrolled_binary: None,
        }
    }
    use limine_bootsmith::{
        config::semantic::BootTarget,
        deployment::{NoObserver, hash_bytes},
    };
    use std::fs;

    fn scope() -> ValidationScope {
        ValidationScope::Single("UEFI/x86-64/x86-64".parse::<BootTarget>().unwrap())
    }

    #[test]
    fn globals_expand_file_macros_decode_gzip_and_skip_unreadable_decorations() {
        use limine_bootsmith::deployment::{BootMedium, DiskCoordinate, LocalVolume};
        use std::os::unix::fs::symlink;

        let fixture = tempfile::tempdir().unwrap();
        let boot = fixture.path();
        let config = boot.join("limine.conf");
        let document = Document::parse("${BG}=boot():/background.qoi\n").unwrap();
        symlink("loop", boot.join("loop")).unwrap();
        // A 40-byte device-tree header compressed with gzip.
        let dtb =
            hex::decode("1f8b08000000000002ffbbc0fbef2d0303830603010000f7a1fe3d28000000").unwrap();
        fs::write(boot.join("board.dtb.gz"), &dtb).unwrap();
        let settings = format!(
            "wallpaper = ['${{BG}}', 'loop']\nterm_font = 'loop'\nglobal_dtb = '$boot():/board.dtb.gz#{}'\n",
            hash_bytes(&dtb),
        );
        let mut settings: LimineSettings = toml::from_str(&settings).unwrap();
        settings.absolutize(boot);
        let scope = scope();
        let target = scope.targets()[0];
        let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coordinate,
                    config: coordinate,
                },
                [LocalVolume::new(coordinate, boot).unwrap()],
            )
            .unwrap();
        let location = test_location(boot, &config, &scope, None);
        let result = settings
            .apply(&document, location, &NamedAssets::new(), Some(&resolver))
            .unwrap();
        assert!(result.document.to_string().contains("wallpaper: ${BG}"));
        assert!(
            result
                .document
                .semantic(target)
                .unwrap()
                .expanded_text()
                .contains("wallpaper: boot():/background.qoi")
        );
        assert!(
            result
                .document
                .to_string()
                .contains("global_dtb: $boot():/board.dtb.gz")
        );
        assert!(!result.document.to_string().contains("term_font:"));
        assert_eq!(result.warnings.len(), 2);
        assert!(
            result
                .warnings
                .iter()
                .all(|warning| warning.contains("loop"))
        );
        assert!(result.artifacts.is_empty());

        let mut settings: LimineSettings = toml::from_str("global_dtb = 'loop'").unwrap();
        settings.absolutize(boot);
        let failure = settings.apply(&document, location, &NamedAssets::new(), Some(&resolver));
        assert!(matches!(failure, Err(error) if error.to_string().contains("limine.global_dtb")));
    }

    #[test]
    fn settings_override_and_restore_literal_globals() {
        let authored = "  TIMEOUT: 8\r\n# Keep this note\r\nwallpaper: boot():/old.qoi\r\n/Boot\r\nprotocol: linux\r\npath: boot():/vmlinuz\r\n";
        let document = Document::parse(authored).unwrap();
        let settings: LimineSettings =
            toml::from_str("timeout = 5\nwallpaper = ['boot():/one.qoi', 'boot():/two.qoi']\n")
                .unwrap();
        let applied = settings
            .apply(
                &document,
                test_location(
                    Path::new("/boot"),
                    Path::new("/boot/limine.conf"),
                    &scope(),
                    None,
                ),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        let text = applied.document.to_string();
        assert!(text.contains("timeout: 5\r\n"));
        assert!(text.contains("# bootsmith-displaced timeout   TIMEOUT: 8\r\n"));
        assert!(text.contains("wallpaper: boot():/one.qoi\r\nwallpaper: boot():/two.qoi\r\n"));
        assert_eq!(
            settings
                .apply(
                    &applied.document,
                    test_location(
                        Path::new("/boot"),
                        Path::new("/boot/limine.conf"),
                        &scope(),
                        None
                    ),
                    &NamedAssets::new(),
                    None
                )
                .unwrap()
                .document
                .to_string(),
            text
        );
        let restored = LimineSettings::default()
            .apply(
                &applied.document,
                test_location(
                    Path::new("/boot"),
                    Path::new("/boot/limine.conf"),
                    &scope(),
                    None,
                ),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert_eq!(restored.document.to_string(), authored);
    }

    #[test]
    fn a_missing_source_reuses_verified_media_and_ignores_corrupted_media() {
        let fixture = tempfile::tempdir().unwrap();
        let boot = fixture.path();
        let config = boot.join("limine.conf");
        let source = boot.join("background.qoi");
        let bytes = b"qoif\0\0\0\x01\0\0\0\x01\x03\x00\xfe\xff\xff\xff\0\0\0\0\0\0\0\x01";
        fs::write(&source, bytes).unwrap();
        fs::write(&config, "# original\n").unwrap();
        let location = boot.join("settings.toml");
        fs::write(
            &location,
            "[limine]\ntimeout = 3\nwallpaper = ['boot():/existing.qoi', 'background.qoi']\n",
        )
        .unwrap();
        let settings = crate::cli::settings::Settings::load(Some(&location))
            .unwrap()
            .unwrap();
        let lock = LockedConfig::acquire(boot, &config).unwrap();
        let original = lock.read().unwrap();
        let applied = settings
            .limine
            .apply(
                &original,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert_eq!(applied.artifacts.len(), 1);
        assert!(
            applied
                .document
                .to_string()
                .contains(&hash_bytes(bytes).to_string())
        );
        let target = boot.join(applied.artifacts[0].relative_path());
        let menu = applied.document.to_string();
        assert!(
            menu.find("boot():/existing.qoi").unwrap() < menu.find("media/wallpaper/").unwrap()
        );
        lock.publish(
            &original,
            &applied.document,
            &applied.artifacts,
            &mut NoObserver,
        )
        .unwrap();
        fs::write(&target, b"edited").unwrap();
        let preview = settings
            .limine
            .apply(
                &applied.document,
                test_location(boot, &config, &scope(), None),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        let next = settings
            .limine
            .apply(
                &applied.document,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert_eq!(preview.document.to_string(), next.document.to_string());
        assert_eq!(
            preview.artifacts[0].relative_path(),
            next.artifacts[0].relative_path()
        );
        assert_ne!(
            preview.artifacts[0].relative_path(),
            applied.artifacts[0].relative_path()
        );
        assert!(!boot.join(preview.artifacts[0].relative_path()).exists());
        fs::write(&target, bytes).unwrap();
        fs::remove_file(source).unwrap();
        let reused = settings
            .limine
            .apply(
                &applied.document,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert_eq!(reused.document.to_string(), applied.document.to_string());
        assert!(reused.artifacts.is_empty());
        assert!(reused.warnings[0].contains("using the deployed copy"));
        let without_wallpaper = LimineSettings::default()
            .apply(
                &reused.document,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        lock.publish(
            &reused.document,
            &without_wallpaper.document,
            &[],
            &mut NoObserver,
        )
        .unwrap();
        let from_backup = settings
            .limine
            .apply(
                &without_wallpaper.document,
                test_location(boot, &config, &scope(), None),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert!(from_backup.artifacts.is_empty());
        assert_eq!(
            from_backup.document.to_string(),
            reused.document.to_string()
        );
        fs::write(target, b"changed").unwrap();
        let missing = settings
            .limine
            .apply(
                &reused.document,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        let menu = missing.document.to_string();
        assert!(menu.contains("wallpaper: boot():/existing.qoi"));
        assert!(!menu.contains("media/wallpaper/"));
        assert!(missing.warnings[0].contains("Limine's default"));
    }

    #[test]
    fn deployed_font_must_match_the_current_glyph_size() {
        let fixture = tempfile::tempdir().unwrap();
        let boot = fixture.path();
        let config = boot.join("limine.conf");
        let source = boot.join("font.bin");
        fs::write(&source, vec![1; 16 * 256]).unwrap();
        fs::write(&config, "# original\n").unwrap();
        let lock = LockedConfig::acquire(boot, &config).unwrap();
        let original = lock.read().unwrap();
        let settings = |height| {
            let mut settings: LimineSettings =
                toml::from_str(&format!("term_font_size = '8x{height}'")).unwrap();
            settings.options.insert(
                "term_font".into(),
                toml::Value::String(source.display().to_string()),
            );
            settings
        };
        let applied = settings(16)
            .apply(
                &original,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        lock.publish(
            &original,
            &applied.document,
            &applied.artifacts,
            &mut NoObserver,
        )
        .unwrap();

        let changed = settings(14)
            .apply(
                &applied.document,
                test_location(boot, &config, &scope(), Some(&lock)),
                &NamedAssets::new(),
                None,
            )
            .unwrap();
        assert!(
            changed
                .document
                .to_string()
                .contains("term_font_size: 8x14")
        );
        assert!(!changed.document.to_string().contains("term_font:"));
        assert!(changed.artifacts.is_empty());
        assert!(changed.warnings[0].contains("Limine's default"));
    }
}
