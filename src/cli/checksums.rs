use std::io;
use std::path::Path;

use limine_bootsmith::{
    config::{Document, semantic::*},
    deployment::{
        ArtifactResolver, DeploymentContext, StagedArtifact, hash_file, hash_request,
        plan_digest_sources,
    },
};

use super::{Outcome, args::Refresh, inspection::select};

pub(super) fn refresh(
    document: &Document,
    context: DeploymentContext<'_>,
    primary: BootTarget,
    args: &Refresh,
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
    apply(document, context, &files, source)
}

pub(super) fn automatic(
    document: &Document,
    context: DeploymentContext<'_>,
    boot: &Path,
    artifacts: &[StagedArtifact],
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
        if file.role() == FileRole::EfiImage
            && matches!(file.authored_digest()?, AuthoredDigest::Missing)
        {
            continue;
        }
        // Unavailable optional and other-target resources are left for normal candidate validation.
        if let Ok(binding) = context.resolver.bind(file.target(), location) {
            let expected = file.authored_digest()?;
            if !matches!(expected, AuthoredDigest::Valid(digest) if digest == hash_file(binding.host_path())?)
            {
                files.push(file);
            }
        }
    }
    apply(document, context, &files, DigestSource::UseSite)
}

fn views(document: &Document, scope: &ValidationScope) -> Outcome<Vec<SemanticConfig>> {
    Ok(scope
        .targets()
        .iter()
        .map(|&target| document.semantic(target))
        .collect::<Result<_, _>>()?)
}

fn apply(
    document: &Document,
    context: DeploymentContext<'_>,
    files: &[FileOccurrence<'_>],
    source: DigestSource,
) -> Outcome<Document> {
    if files.is_empty() {
        return Ok(document.clone());
    }
    let plan = plan_digest_sources(document, context.scope, files, source, context.resolver)?;
    let results = plan
        .requests()
        .map(hash_request)
        .collect::<io::Result<Vec<_>>>()?;
    Ok(plan.apply(document, results)?)
}
