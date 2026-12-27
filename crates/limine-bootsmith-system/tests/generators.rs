use std::fs;
use std::num::NonZeroUsize;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use limine_bootsmith_core::deployment::*;
use limine_bootsmith_core::managed::{BootVariant, KernelKey, ManagedGroup, MenuUpdatePolicy};
use limine_bootsmith_core::manifest::{
    ManifestPublication, ProducedBoot, ProducedEntry, ProducerStore, plan_manifests,
};
use limine_bootsmith_system::arch::{EmbeddedCommandLine, KernelOutput, Mkinitcpio, UkiOptions};
use limine_bootsmith_system::build::{
    BuildArtifacts, BuildJob, KernelInstance, KernelRules, run_jobs,
};
use limine_bootsmith_system::generators::{Booster, Dracut, Microcode};
use limine_config::{
    Document, EntryTitle,
    semantic::{Architecture, BootTarget, ValidationScope},
};

#[test]
fn command_line_rules_apply_specific_precedence_and_preserve_arguments() {
    let rules: KernelRules = toml::from_str(
        r#"
cmdline.append = 'quiet quiet'
[generators.booster]
cmdline.append = 'rd.luks.name=uuid=crypt'
[variants.fallback]
cmdline.append = 'systemd.unit=rescue.target'
[generators.dracut.variants.fallback]
cmdline = ""
"#,
    )
    .unwrap();
    rules.validate().unwrap();
    let base = "root=UUID=uuid note=\"quoted value\"".parse().unwrap();
    let resolve = |generator, variant| {
        rules
            .resolve(Some(&base), generator, variant)
            .unwrap()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        resolve("booster", BootVariant::Fallback),
        r#"root=UUID=uuid note="quoted value" quiet quiet rd.luks.name=uuid=crypt systemd.unit=rescue.target"#
    );
    assert_eq!(
        resolve("mkinitcpio", BootVariant::Normal),
        r#"root=UUID=uuid note="quoted value" quiet quiet"#
    );
    assert_eq!(resolve("dracut", BootVariant::Fallback), "");
    assert!(
        rules
            .resolve(None, "booster", BootVariant::Normal)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        rules
            .resolve(None, "dracut", BootVariant::Fallback)
            .unwrap()
            .unwrap()
            .as_str(),
        ""
    );
    assert!(toml::from_str::<KernelRules>("unknown = true").is_err());
}

#[test]
fn dracut_inventory_supports_two_versions_without_an_arch_adapter() {
    let temp = tempfile::tempdir().unwrap();
    let staging = temp.path();
    let generator = staging.join("fake-dracut");
    fs::write(
        &generator,
        r#"#!/bin/sh
[ "$1" = --kver ] || exit 1
version=$2
while [ $# -gt 1 ]; do
    case "$1" in
        --tmpdir) test -d "$2" || exit 2 ;;
        --logfile) printf '%s\n' "$version" > "$2" || exit 3 ;;
    esac
    shift
done
printf 'initrd for %s\n' "$version" > "$1"
"#,
    )
    .unwrap();
    fs::set_permissions(&generator, fs::Permissions::from_mode(0o755)).unwrap();
    let kernels: Vec<_> = ["6.8.1", "6.8.2"]
        .into_iter()
        .map(|version| {
            let image = staging.join(format!("vmlinuz-{version}"));
            fs::write(&image, version).unwrap();
            KernelInstance {
                id: format!("linux-{version}").parse().unwrap(),
                version: version.into(),
                image,
                flavor: Some("linux".into()),
            }
        })
        .collect();
    let destinations = [staging.join("initrd-1"), staging.join("initrd-2")];
    let microcode = staging.join("cpu-ucode.img");
    let early = [staging.join("early.img")];
    fs::write(&microcode, b"microcode").unwrap();
    fs::write(&early[0], b"early").unwrap();
    let jobs: Vec<_> = kernels
        .iter()
        .zip(&destinations)
        .map(|(kernel, destination)| BuildJob {
            observer: &limine_bootsmith_system::build::Observer::SILENT,
            workspace: staging,
            kernel,
            variant: BootVariant::Normal,
            output: &KernelOutput::Linux,
            early_initrds: &early,
            destination,
            cpu: Some(Architecture::X86_64),
            command_line: None,
        })
        .collect();
    let mut dracut = Dracut {
        program: generator,
        microcode: Microcode {
            image: Some(microcode.clone()),
            ..Microcode::default()
        },
        ..Dracut::default()
    };
    let completed = run_jobs(&jobs, &mut dracut, staging, NonZeroUsize::new(2))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
    let scope = ValidationScope::Single(target);

    let group = ManagedGroup::new(
        "e84d81cec6234fd6a4a8f3a92794593c".parse().unwrap(),
        EntryTitle::new("Example Linux").unwrap(),
    )
    .unwrap();
    let store = ProducerStore::open(&staging.join("kernels"), group.machine()).unwrap();
    let (keys, entries): (Vec<_>, Vec<_>) = completed
        .into_iter()
        .zip(destinations)
        .map(|(build, destination)| {
            assert_eq!(build.generator, Some("dracut"));
            let BuildArtifacts::Linux { initrds } = build.artifacts else {
                panic!("expected Linux artifacts");
            };
            assert_eq!(initrds, [early[0].clone(), microcode.clone(), destination]);
            let key = KernelKey::new(build.kernel.id, build.variant)
                .with_generator(build.generator.unwrap())
                .unwrap();
            let entry = ProducedEntry::new(
                key.clone(),
                EntryTitle::new(&build.kernel.version).unwrap(),
                &[target],
                ProducedBoot::Linux {
                    kernel: build.kernel.image,
                    initrds,
                    command_line: build.command_line,
                },
            );
            (key, entry)
        })
        .unzip();
    let paths = [store.persist(&group, &entries, &[]).unwrap()];
    let boot = staging.join("esp");
    fs::create_dir(&boot).unwrap();
    let config = boot.join("limine.conf");
    fs::write(&config, "# Host menu\n").unwrap();
    let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
    let mut resolver = DiskResolver::new();
    resolver
        .add_target(
            target,
            BootMedium::Disk {
                boot: coordinate,
                config: coordinate,
            },
            [LocalVolume::new(coordinate, &boot).unwrap()],
        )
        .unwrap();
    let lock = LockedConfig::acquire(&boot, &config).unwrap();
    let options = || ManifestPublication {
        context: DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        },
        mode: PublicationMode::Plain,
        minimum_free_bytes: 0,
    };
    let before = lock.read().unwrap();
    let policy = MenuUpdatePolicy::default();
    plan_manifests(&before, &scope, &paths, &policy)
        .unwrap()
        .apply(&lock, &before, options(), &mut NoObserver)
        .unwrap();
    let current = lock.read().unwrap();
    let source = format!("default_entry: Example Linux/6.8.2\n{current}");
    fs::write(&config, &source).unwrap();
    let current = Document::parse(&source).unwrap();
    let remove = store.persist(&group, &[], &keys[..1]).unwrap();
    plan_manifests(&current, &scope, &[remove], &policy)
        .unwrap()
        .apply(&lock, &current, options(), &mut NoObserver)
        .unwrap();
    let current = lock.read().unwrap().to_string();
    assert!(!current.contains("//6.8.1"));
    assert!(current.contains("//6.8.2"));
    assert!(current.contains("default_entry: Example Linux/6.8.2"));
}

#[test]
fn dracut_native_and_ukify_embed_the_same_resolved_command_line() {
    const FIXTURE: &str = "BOOTSMITH_TEST_UKI_COMMAND_LINE";
    const TEST: &str = "dracut_native_and_ukify_embed_the_same_resolved_command_line";
    let directory = if let Some(directory) = std::env::var_os(FIXTURE) {
        PathBuf::from(directory)
    } else {
        let temp = tempfile::tempdir().unwrap();
        let path = std::env::join_paths(
            std::iter::once(temp.path().to_path_buf())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(FIXTURE, temp.path())
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    };

    let mut pe = vec![0; 648];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[70..72].copy_from_slice(&3u16.to_le_bytes());
    pe[84..86].copy_from_slice(&112u16.to_le_bytes());
    pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[156..158].copy_from_slice(&10u16.to_le_bytes());
    for (index, (name, start, size)) in [
        (".cmdline", 512u32, 128u32),
        (".initrd", 640, 4),
        (".linux", 644, 4),
    ]
    .into_iter()
    .enumerate()
    {
        let offset = 200 + index * 40;
        pe[offset..offset + name.len()].copy_from_slice(name.as_bytes());
        pe[offset + 8..offset + 12].copy_from_slice(&size.to_le_bytes());
        pe[offset + 16..offset + 20].copy_from_slice(&size.to_le_bytes());
        pe[offset + 20..offset + 24].copy_from_slice(&start.to_le_bytes());
    }
    pe[640..648].copy_from_slice(b"INITCODE");
    fs::write(directory.join("fixture.efi"), pe).unwrap();
    for program in ["dracut", "ukify"] {
        let path = directory.join(program);
        fs::write(
            &path,
            r#"#!/bin/sh
cmdline=
output=
is_uki=
while [ $# -gt 0 ]; do
    case "$1" in
        --kernel-cmdline|--cmdline) cmdline=$2; shift ;;
        --uefi|build) is_uki=1 ;;
        --output) output=$2; shift ;;
        --kver|--tmpdir|--logfile|--kernel-image|--linux|--uname|--initrd) shift ;;
        --*) ;;
        *) output=$1 ;;
    esac
    shift
done
if [ -n "$is_uki" ]; then
    cp "$BOOTSMITH_TEST_UKI_COMMAND_LINE/fixture.efi" "$output"
    printf '%s' "$cmdline" | dd of="$output" bs=1 seek=512 conv=notrunc status=none
else
    printf 'INIT' > "$output"
fi
"#,
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let kernel = KernelInstance {
        id: "linux-test".parse().unwrap(),
        version: "6.8".into(),
        image: directory.join("vmlinuz"),
        flavor: None,
    };
    fs::write(&kernel.image, b"CODE").unwrap();
    let text = "root=UUID=fixture note=\"quoted value\" rw";
    let line = text.parse().unwrap();
    let source = directory.join("command-line");
    fs::write(&source, format!("{text}\r\n")).unwrap();
    for native_uki in [false, true] {
        let mut runner = Dracut {
            program: directory.join("dracut"),
            microcode: Microcode {
                vendor: || None,
                ..Microcode::default()
            },
            native_uki,
            ..Dracut::default()
        };
        for (index, (input, override_line, expected)) in [
            (
                EmbeddedCommandLine::Text("ignored".parse().unwrap()),
                Some(&line),
                Some(text),
            ),
            (EmbeddedCommandLine::File(source.clone()), None, Some(text)),
            (EmbeddedCommandLine::Disabled, None, Some("")),
            (
                EmbeddedCommandLine::File(directory.join("missing")),
                None,
                None,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let output = KernelOutput::Uki(UkiOptions {
                command_line: input,
                ..UkiOptions::default()
            });
            let destination = directory.join(format!("uki-{native_uki}-{index}.efi"));
            let job = BuildJob {
                observer: &limine_bootsmith_system::build::Observer::SILENT,
                workspace: &directory,
                kernel: &kernel,
                variant: BootVariant::Normal,
                output: &output,
                early_initrds: &[],
                destination: &destination,
                cpu: Some(Architecture::X86_64),
                command_line: override_line,
            };
            let result = run_jobs(&[job], &mut runner, &directory, NonZeroUsize::new(1))
                .pop()
                .unwrap();
            let Some(expected) = expected else {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
                assert!(!destination.exists());
                continue;
            };
            let build = result.unwrap();
            assert_eq!(build.variant, BootVariant::Normal);
            assert_eq!(build.generator, Some("dracut"));
            let BuildArtifacts::Uki { image } = build.artifacts else {
                panic!("expected UKI output");
            };
            assert_eq!(image, destination);
            let bytes = fs::read(image).unwrap();
            let pe = EfiImage::parse(&bytes).unwrap();
            assert_eq!(
                std::str::from_utf8(pe.section(".cmdline").unwrap())
                    .unwrap()
                    .trim_end_matches('\0'),
                expected
            );
        }
    }
}

#[test]
#[ignore = "requires installed x86-64 kernels, mkinitcpio, Booster, ukify, and Secure Boot signing tools"]
fn installed_generators_build_and_sign_real_ukis() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path();
    let modules = PathBuf::from("/usr/lib/modules");
    let mut kernel_dirs: Vec<_> = fs::read_dir(&modules)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("vmlinuz").is_file())
        .collect();
    kernel_dirs.sort();
    let kernel_dir = &kernel_dirs[0];
    let kernel = KernelInstance {
        id: "disposable-test".parse().unwrap(),
        version: kernel_dir.file_name().unwrap().to_string_lossy().into(),
        image: kernel_dir.join("vmlinuz"),
        flavor: None,
    };
    let credentials = EfiSigner {
        key: directory.join("demo.key"),
        certificate: directory.join("demo.crt"),
    };
    let output = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-x509",
            "-batch",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Bootsmith disposable test/",
            "-keyout",
        ])
        .arg(&credentials.key)
        .arg("-out")
        .arg(&credentials.certificate)
        .output()
        .unwrap();
    assert!(output.status.success());
    let policy = UkiPolicy {
        signer: Some(credentials.clone()),
        secure_boot: None,
        allow_unsigned: false,
    };
    let mut calls = vec![
        Box::new(Mkinitcpio::default()) as Box<dyn limine_bootsmith_system::arch::BuildRunner>,
        Box::new(Booster {
            microcode: Microcode {
                vendor: || None,
                ..Microcode::default()
            },
            ..Booster::default()
        }),
    ];
    if let Some(program) = std::env::var_os("BOOTSMITH_TEST_DRACUT") {
        calls.push(Box::new(Dracut {
            program: program.into(),
            microcode: Microcode {
                vendor: || None,
                ..Microcode::default()
            },
            ..Dracut::default()
        }));
    }
    let cmdline = "root=UUID=01234567-89ab-cdef-0123-456789abcdef rw quiet"
        .parse()
        .unwrap();
    let clean_ukify = directory.join("ukify.conf");
    fs::write(&clean_ukify, "[UKI]\n").unwrap();
    let options = KernelOutput::Uki(UkiOptions {
        command_line: EmbeddedCommandLine::Text(cmdline),
        ukify_config: Some(clean_ukify),
        ..UkiOptions::default()
    });
    for mut runner in calls {
        let name = runner.generator().unwrap();
        let image = directory.join(format!("{name}.efi"));
        let job = BuildJob {
            observer: &limine_bootsmith_system::build::Observer::SILENT,
            workspace: directory,
            kernel: &kernel,
            variant: BootVariant::Normal,
            output: &options,
            early_initrds: &[],
            destination: &image,
            cpu: Some(Architecture::X86_64),
            command_line: None,
        };
        let started = std::time::Instant::now();
        run_jobs(&[job], &mut *runner, directory, NonZeroUsize::new(1))
            .pop()
            .unwrap()
            .unwrap();
        let KernelOutput::Uki(uki) = &options else {
            unreachable!()
        };
        let EmbeddedCommandLine::Text(line) = &uki.command_line else {
            unreachable!()
        };
        policy
            .verify_build(
                &image,
                Architecture::X86_64,
                &fs::read(&kernel.image).unwrap(),
                line.as_str(),
                None,
            )
            .unwrap();
        credentials.verify(&image).unwrap();
        eprintln!(
            "{name} signed {} bytes in {:.2}s",
            fs::metadata(&image).unwrap().len(),
            started.elapsed().as_secs_f64()
        );
    }
}

#[test]
fn native_dracut_forwards_supported_uki_overrides_and_rejects_the_others() {
    use limine_bootsmith_system::arch::{BuildOutput, BuildRequest, BuildRunner};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let program = dir.join("dracut");
    let args = dir.join("dracut.args");
    fs::write(
        &program,
        b"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\nexit 42\n",
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let mut runner = Dracut {
        program,
        native_uki: true,
        ..Dracut::default()
    };
    let kernel = dir.join("vmlinuz");
    let stub = dir.join("custom stub.efi");
    let splash = dir.join("custom splash.bmp");
    let destination = dir.join("uki.efi");
    let run = |runner: &mut Dracut,
               os_release: Option<&std::path::Path>,
               ukify_config: Option<&std::path::Path>| {
        runner.build(&BuildRequest {
            observer: &limine_bootsmith_system::build::Observer::SILENT,
            label: None,
            workspace: dir,
            version: "6.1",
            variant: BootVariant::Normal,
            output: BuildOutput::Uki {
                stub: Some(&stub),
                splash: Some(&splash),
                os_release,
                ukify_config,
            },
            kernel_image: &kernel,
            early_initrds: &[],
            cpu: Some(Architecture::X86_64),
            command_line: None,
            destination: &destination,
        })
    };
    for (os_release, ukify_config, missing) in [
        (Some(dir.join("os-release")), None, "os_release"),
        (None, Some(dir.join("ukify.conf")), "ukify_config"),
    ] {
        let error = run(&mut runner, os_release.as_deref(), ukify_config.as_deref()).unwrap_err();
        assert!(error.to_string().contains(missing));
        assert!(!args.exists());
    }
    let failure = run(&mut runner, None, None).unwrap_err();
    assert!(failure.to_string().contains("42"));
    let recorded = fs::read_to_string(args).unwrap();
    let arguments = recorded.lines().collect::<Vec<_>>();
    for (flag, path) in [("--uefi-stub", &stub), ("--uefi-splash-image", &splash)] {
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair == [flag, path.to_str().unwrap()])
        );
    }
}
