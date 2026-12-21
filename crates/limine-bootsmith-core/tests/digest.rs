use std::fs;

use limine_bootsmith_core::deployment::*;
use limine_config::Document;
use limine_config::semantic::*;

const UEFI: BootTarget =
    BootTarget::new(Firmware::Uefi, Architecture::X86_64, Architecture::X86_64);
const BIOS: BootTarget = BootTarget::new(Firmware::Bios, Architecture::X86_64, Architecture::Ia32);

fn document(text: &str) -> Document {
    Document::parse(text).unwrap()
}
fn single_disk(targets: &[BootTarget], directory: &std::path::Path) -> DiskResolver {
    let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
    let medium = BootMedium::Disk {
        boot: coordinate,
        config: coordinate,
    };
    let volume = LocalVolume::new(coordinate, directory).unwrap();
    let mut resolver = DiskResolver::new();
    for &target in targets {
        resolver
            .add_target(target, medium, [volume.clone()])
            .unwrap();
    }
    resolver
}

#[test]
fn shared_digest_requires_evidence_bound_to_each_volume_and_revision() {
    let uefi_dir = tempfile::tempdir().unwrap();
    let bios_dir = tempfile::tempdir().unwrap();
    let current = document("/Linux\n  protocol: linux\n  path: boot():/vmlinuz-${LOADER_ARCH}\n");
    fs::write(uefi_dir.path().join("vmlinuz-x86-64"), b"stored bytes").unwrap();
    fs::write(bios_dir.path().join("vmlinuz-ia-32"), b"stored bytes").unwrap();
    let mut resolver = single_disk(&[UEFI], uefi_dir.path());
    let coord = DiskCoordinate::new(false, 1, 1).unwrap();
    resolver
        .add_target(
            BIOS,
            BootMedium::Disk {
                boot: coord,
                config: coord,
            },
            [LocalVolume::new(coord, bios_dir.path()).unwrap()],
        )
        .unwrap();
    let scope = ValidationScope::shared([UEFI, BIOS]).unwrap();
    let plan = {
        let view = current.semantic(UEFI).unwrap();
        plan_digests(&current, &scope, &[view.files().next().unwrap()], &resolver).unwrap()
    };
    let requests: Vec<_> = plan.requests().collect();
    assert_eq!(requests.len(), 2);
    let worker = std::thread::spawn(move || {
        requests
            .into_iter()
            .map(|request| hash_request(request).unwrap())
            .collect::<Vec<_>>()
    });
    let evidence = worker.join().unwrap();
    let updated = plan.apply(&current, evidence.clone()).unwrap();
    assert!(
        updated
            .to_string()
            .contains(&format!("#{}", hash_bytes(b"stored bytes")))
    );
    assert!(matches!(
        plan.apply(&updated, evidence.clone()),
        Err(DigestError::Edit(SemanticEditError::StaleRevision))
    ));
    assert!(matches!(
        plan.apply(&current, [evidence[0].clone()]),
        Err(DigestError::MissingResult(_))
    ));
    assert!(matches!(
        plan.apply(&current, [evidence[0].clone(), evidence[0].clone()]),
        Err(DigestError::DuplicateResult(_))
    ));
    let mut wrong = evidence.clone();
    wrong[0].observed = wrong[1].observed.clone();
    assert!(matches!(
        plan.apply(&current, wrong),
        Err(DigestError::WrongArtifact(_))
    ));
    let mut conflict = evidence.clone();
    conflict[0].digest = Blake2bDigest::from_bytes([81; 64]);
    assert!(matches!(
        plan.apply(&current, conflict),
        Err(DigestError::Edit(SemanticEditError::Conflict { .. }))
    ));
    let view = current.semantic(BIOS).unwrap();
    let other = plan_digests(&current, &scope, &[view.files().next().unwrap()], &resolver).unwrap();
    assert!(matches!(
        other.apply(&current, evidence),
        Err(DigestError::ForeignResult)
    ));
    assert_eq!(
        current.to_string(),
        "/Linux\n  protocol: linux\n  path: boot():/vmlinuz-${LOADER_ARCH}\n"
    );
}

#[test]
fn shared_digest_macros_require_explicit_rewrite_and_account_for_use_sites() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a"), b"same").unwrap();
    fs::write(dir.path().join("b"), b"same").unwrap();
    let resolver = single_disk(&[UEFI], dir.path());
    let source = concat!(
        "${H}=oops\n/A\nprotocol: linux\npath: boot():/a#${H}\n",
        "/B\nprotocol: linux\npath: boot():/b#${H}\n"
    );
    let current = document(source);
    let view = current.semantic(UEFI).unwrap();
    let file = view.files().next().unwrap();
    let scope = ValidationScope::Single(UEFI);
    let error = plan_digests(&current, &scope, &[file], &resolver).unwrap_err();
    let DigestError::Edit(SemanticEditError::Field(error)) = error else {
        panic!("{error}")
    };
    assert_eq!(error.kind, SemanticErrorKind::AmbiguousSource);
    assert!(error.origin.macros[0].definition.is_some());

    for (source_mode, count) in [
        (DigestSource::UseSite, 1),
        (DigestSource::SharedDefinition, 2),
    ] {
        let plan = plan_digest_sources(&current, &scope, &[file], source_mode, &resolver).unwrap();
        assert_eq!(plan.requests().len(), count);
        let results = plan
            .requests()
            .map(hash_request)
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        let updated = plan.apply(&current, results).unwrap();
        let hash = hash_bytes(b"same").to_string();
        let expected = if count == 1 {
            source.replacen("#${H}", &format!("#{hash}"), 1)
        } else {
            source.replace("=oops", &format!("={hash}"))
        };
        assert_eq!(updated.to_string(), expected);
    }
    let affected = document(&(source.to_owned() + "cmdline: should-keep-${H}\n"));
    let view = affected.semantic(UEFI).unwrap();
    assert!(matches!(
        plan_digest_sources(
            &affected,
            &scope,
            &[view.files().next().unwrap()],
            DigestSource::SharedDefinition,
            &resolver
        ),
        Err(DigestError::Edit(SemanticEditError::Conflict { .. }))
    ));
}

#[test]
fn ipv4_boot_is_unresolved_for_disk_or_pxe_host_operations() {
    let dir = tempfile::tempdir().unwrap();
    let current = document("/Test\nprotocol: linux\npath: boot(192.0.2.1):/kernel\n");
    let view = current.semantic(UEFI).unwrap();
    let checksum = view.files().next().unwrap().checksum_target().unwrap();
    let mut resolver = single_disk(&[UEFI], dir.path());
    assert!(resolver.bind(UEFI, checksum).is_err());
    resolver.add_target(UEFI, BootMedium::Pxe, []).unwrap();
    assert!(resolver.bind(UEFI, checksum).is_err());
}
