use std::io;
use std::path::Path;

use limine_bootsmith_core::deployment::{
    ArtifactResolver, DeploymentContext, DigestDependencies, ManagedDigests, StagedArtifact,
    plan_digest_sources,
};
use limine_config::{Document, semantic::*};

use super::{Outcome, args::Refresh, inspection::select};

pub(super) fn refresh(
    document: &Document,
    context: DeploymentContext<'_>,
    primary: BootTarget,
    args: &Refresh,
    inventory: &ManagedDigests,
    dependencies: &mut DigestDependencies,
) -> Outcome<Document> {
    let views = views(document, context.scope)?;
    let primary = views
        .iter()
        .find(|view| view.target() == primary)
        .expect("primary target in scope");
    let selected = if args.selection.entry.is_some() || args.selection.id.is_some() {
        let entry = select(
            primary,
            args.selection.entry.as_ref(),
            args.selection.id.as_ref(),
        )?;
        let source = entry.origin().line;
        views
            .iter()
            .flat_map(|view| view.entries())
            .filter(|entry| entry.origin().line == source)
            .flat_map(|entry| entry.file_occurrences())
            .collect::<Vec<_>>()
    } else {
        views.iter().flat_map(SemanticConfig::files).collect()
    };
    let mut files = Vec::new();
    for file in selected {
        if args.role.is_some_and(|role| file.role() != role.into()) {
            continue;
        }
        let location = file.checksum_target()?;
        if matches!(location.resource(), ResourceRef::Tftp(_)) {
            if args.selection.entry.is_some() || args.selection.id.is_some() || args.role.is_some()
            {
                return Err(
                    io::Error::other(format!("{} is a remote reference", location.path())).into(),
                );
            }
            continue;
        }
        files.push(file);
    }
    let source = DigestSource::from(args.source);
    apply(document, context, &files, source, inventory, dependencies)
}

pub(super) fn automatic(
    document: &Document,
    context: DeploymentContext<'_>,
    boot: &Path,
    artifacts: &[StagedArtifact],
    inventory: &ManagedDigests,
    dependencies: &mut DigestDependencies,
    damage: &mut Vec<String>,
) -> Outcome<Document> {
    let views = views(document, context.scope)?;
    let mut files = Vec::new();
    for file in views.iter().flat_map(SemanticConfig::files) {
        let Ok(location) = file.checksum_target() else {
            continue;
        };
        let Ok((_, volume, relative)) = context.resolver.destination(file.target(), location)
        else {
            continue;
        };
        if volume == boot
            && artifacts
                .iter()
                .any(|artifact| artifact.relative_path() == relative)
        {
            continue;
        }
        // A missing managed reference is incomplete work. Optional external
        // resources still go through normal candidate validation.
        let binding = match context.resolver.bind(file.target(), location) {
            Ok(binding) => binding,
            Err(error) => {
                if inventory.tracks(volume, relative) {
                    let message =
                        format!("{error}. Rebuild the owning kernel or redeploy its manifest");
                    if !damage.contains(&message) {
                        damage.push(message);
                    }
                }
                continue;
            }
        };
        let expected = file.authored_digest()?;
        if file.role() == FileRole::EfiImage
            && matches!(expected, AuthoredDigest::Missing)
            && inventory.expected(binding.identity())?.is_none()
        {
            continue;
        }
        let observed = binding.hash()?;
        if let Err(error) = inventory.check(binding.identity(), observed) {
            if !damage.contains(&error.to_string()) {
                damage.push(error.to_string());
            }
            continue;
        }
        if !matches!(expected, AuthoredDigest::Valid(digest) if digest == observed) {
            files.push(file);
        } else if inventory.expected(binding.identity())?.is_some() {
            dependencies.retain_digest(file.target(), file.detach()?, binding, observed)?;
        }
    }
    apply(
        document,
        context,
        &files,
        DigestSource::UseSite,
        inventory,
        dependencies,
    )
}

fn views(document: &Document, scope: &ValidationScope) -> Outcome<Vec<SemanticConfig>> {
    Ok(scope
        .targets()
        .iter()
        .map(|&target| document.semantic(target))
        .collect::<Result<_, _>>()?)
}

pub(super) fn apply(
    document: &Document,
    context: DeploymentContext<'_>,
    files: &[FileOccurrence<'_>],
    source: DigestSource,
    inventory: &ManagedDigests,
    dependencies: &mut DigestDependencies,
) -> Outcome<Document> {
    if files.is_empty() {
        return Ok(document.clone());
    }
    let plan = plan_digest_sources(document, context.scope, files, source, context.resolver)?;
    let results = plan
        .requests()
        .map(|request| dependencies.checked_digest(inventory, request))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(plan.apply(document, results)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_bootsmith_core::{
        deployment::*,
        managed::{BootVariant, KernelKey},
    };
    use std::fs;

    #[test]
    fn current_managed_checksum_is_still_required_at_publication() -> Outcome<()> {
        let root = tempfile::tempdir()?;
        let boot = root.path();
        let config = boot.join("limine.conf");
        fs::write(&config, "# before\n")?;
        let source = boot.join("vmlinuz");
        fs::write(&source, "kernel")?;
        let key = KernelKey::new("linux".parse()?, BootVariant::Normal);
        let asset = StagedArtifact::from_file(
            &source,
            "1234567890abcdef1234567890abcdef".parse()?,
            &key,
            AssetKind::Kernel,
        )?;
        let menu = Document::parse(&format!(
            "/Linux\nprotocol: linux\npath: {}\n",
            asset.uri()?
        ))?;
        let lock = LockedConfig::acquire(boot, &config)?;
        lock.publish(
            &lock.read()?,
            &menu,
            std::slice::from_ref(&asset),
            &mut NoObserver,
        )?;
        let target = "UEFI/x86-64/x86-64".parse()?;
        let scope = ValidationScope::Single(target);
        let coord = DiskCoordinate::new(false, 1, 1)?;
        let mut resolver = DiskResolver::new();
        resolver.add_target(
            target,
            BootMedium::Disk {
                config: coord,
                boot: coord,
            },
            [LocalVolume::new(coord, boot)?],
        )?;
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let candidate = Document::parse(&format!("# unrelated edit\n{menu}"))?;
        let mut dependencies = DigestDependencies::default();
        let mut damage = vec![];
        let checked = automatic(
            &candidate,
            context,
            boot,
            &[],
            &ManagedDigests::read(boot, &config)?,
            &mut dependencies,
            &mut damage,
        )?;
        assert!(damage.is_empty());
        assert_eq!(checked.to_string(), candidate.to_string());
        fs::write(boot.join(asset.relative_path()), "changed")?;
        let result = lock
            .prepare(PublicationRequest {
                before: &menu,
                candidate: &checked,
                artifacts: &[],
                mode: PublicationMode::Plain,
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            })?
            .with_dependencies(dependencies)
            .apply(&mut NoObserver);
        assert!(matches!(result, Err(PublishError::Collision(_))));
        assert_eq!(fs::read_to_string(config)?, menu.to_string());
        Ok(())
    }
}
