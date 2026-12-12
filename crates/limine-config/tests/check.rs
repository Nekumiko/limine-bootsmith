use limine_config::{
    TextRange,
    check::{CheckDiagnostic, CheckMode, CheckReport, Severity, check},
    semantic::BootTarget,
};

const EFI: &str = "UEFI/x86-64/x86-64";
const BIOS: &str = "BIOS/x86-64/ia-32";
const IA32: &str = "UEFI/x86-64/ia-32";
const ARM: &str = "UEFI/aarch64/aarch64";

fn semantic<'a>(source: &'a str, targets: &[&str]) -> CheckReport<'a> {
    let targets: Vec<_> = targets
        .iter()
        .map(|target| target.parse().unwrap())
        .collect();
    check(source.as_bytes(), CheckMode::Semantic(&targets))
}

fn codes<'a>(report: &'a CheckReport<'_>) -> Vec<&'a str> {
    report
        .diagnostics
        .iter()
        .map(|item| item.finding.code)
        .collect()
}

fn diagnosis<'a>(report: &'a CheckReport<'_>, code: &str) -> &'a CheckDiagnostic {
    report
        .diagnostics
        .iter()
        .find(|item| item.finding.code == code)
        .unwrap_or_else(|| panic!("missing {code} in {:?}", report.diagnostics))
}

fn authored(source: &str, span: TextRange) -> &str {
    &source[usize::from(span.start())..usize::from(span.end())]
}

#[test]
fn checks_authored_bytes_and_each_malformed_macro() {
    let invalid = check(b"# \xc3\xa9\xff\xfe", CheckMode::SyntaxOnly);
    let span = diagnosis(&invalid, "invalid_utf8").finding.span.unwrap();
    assert_eq!((u32::from(span.start()), u32::from(span.end())), (4, 5));

    let source = format!(
        "timeout: no\r\n# bare\r return and NUL\0\n# ${{bad\n${{{}}}={}\n",
        "X".repeat(1024),
        "Y".repeat(2048),
    );
    let report = check(source.as_bytes(), CheckMode::SyntaxOnly);
    assert_eq!(
        codes(&report),
        [
            "bare_carriage_return",
            "nul_byte",
            "unclosed_macro",
            "macro_name_too_long",
            "macro_value_too_long"
        ]
    );
    assert_eq!(
        authored(&source, report.diagnostics[0].finding.span.unwrap()),
        "\r"
    );
    assert_eq!(
        authored(&source, report.diagnostics[1].finding.span.unwrap()),
        "\0"
    );
}

#[test]
fn forward_macros_form_the_menu_and_preserve_authored_origins() {
    let source = concat!(
        "timeout: no\r\n${GROUP}\r\n//Arch é\r\nprotocol: linux\r\n",
        "path: boot():/é${SUFFIX}\r\ncmdline: é${UNDEFINED}${EMPTY}\r\n",
        "${EMPTY}=\r\n${GROUP}=/OSes\r\n${SUFFIX}=#abc\r\n",
    );
    let syntax = check(source.as_bytes(), CheckMode::SyntaxOnly);
    assert_eq!(codes(&syntax), ["undefined_macro"]);
    let report = semantic(source, &[EFI]);
    let invalid = &diagnosis(&report, "invalid_digest").finding;
    assert_eq!(invalid.severity, Severity::Error);
    assert_eq!(authored(source, invalid.span.unwrap()), "${SUFFIX}");
    assert!(invalid.related.iter().any(|related| {
        related.label == "macro definition"
            && authored(source, related.span) == "${SUFFIX}=#abc\r\n"
    }));
    assert_eq!(
        authored(
            source,
            diagnosis(&report, "undefined_macro").finding.span.unwrap()
        ),
        "${UNDEFINED}"
    );
    assert!(!codes(&report).contains(&"orphan_entry"));
    assert!(!codes(&report).contains(&"missing_required_option"));
}

#[test]
fn effective_structure_checks_builtins_and_literal_lines() {
    let clean =
        "timeout: no\n${GROUP}\n//Arch\nprotocol: linux\npath: boot():/vmlinuz\n${GROUP}=/OSes\n";
    assert!(semantic(clean, &[EFI]).diagnostics.is_empty());
    assert!(
        check(clean.as_bytes(), CheckMode::SyntaxOnly)
            .diagnostics
            .is_empty()
    );

    let source = "${ARCH}\n//Possible\nnot an option ${LOADER_ARCH}\n/Root\n///Orphan\n";
    let syntax = check(source.as_bytes(), CheckMode::SyntaxOnly);
    assert_eq!(
        codes(&syntax),
        [
            "ignored_line",
            "orphan_entry",
            "ignored_line",
            "orphan_entry"
        ]
    );
    assert_eq!(
        authored(source, syntax.diagnostics[3].finding.span.unwrap()),
        "///"
    );
    assert_eq!(
        authored(source, syntax.diagnostics[1].finding.span.unwrap()),
        "//"
    );
    let report = semantic(source, &[EFI]);
    assert_eq!(
        codes(&report),
        [
            "ignored_line",
            "orphan_entry",
            "ignored_line",
            "orphan_entry"
        ]
    );
    let deep = format!("/Root\n{}Too deep\n", "/".repeat(65));
    assert_eq!(
        codes(&check(deep.as_bytes(), CheckMode::SyntaxOnly)),
        ["entry_too_deep"]
    );
}

#[test]
fn validates_port_matrix_and_multiboot_dispatch() {
    for target in [
        EFI,
        BIOS,
        IA32,
        ARM,
        "BIOS/ia-32/ia-32",
        "UEFI/loongarch64/loongarch64",
    ] {
        assert!(
            target.parse::<BootTarget>().unwrap().is_supported(),
            "{target}"
        );
    }
    for target in [
        "BIOS/aarch64/aarch64",
        "BIOS/x86-64/x86-64",
        "UEFI/ia-32/x86-64",
        "UEFI/aarch64/ia-32",
    ] {
        assert!(
            !target.parse::<BootTarget>().unwrap().is_supported(),
            "{target}"
        );
    }

    let source = concat!(
        "timeout: no\n/Linux\nprotocol: linux\npath: boot():/vmlinuz\n",
        "/Multiboot\nprotocol: multiboot1\npath: boot():/mb1\n",
        "/Multiboot\nprotocol: multiboot2\npath: boot():/mb2\n",
        "/Hidden\nprotocol: multiboot2\nif_loader_arch: ia-32 x86-64\npath: boot():/mb\n",
        "/EFI\nprotocol: efi_boot_entry\nentry: System\n",
        "/BIOS\nprotocol: bios_chainload\n",
    );
    assert!(semantic(source, &[EFI, BIOS, IA32]).diagnostics.is_empty());
    let report = semantic(source, &[EFI, BIOS, IA32, ARM]);
    assert_eq!(
        codes(&report),
        ["unsupported_protocol", "unsupported_protocol"]
    );
    assert!(
        report
            .diagnostics
            .iter()
            .all(|item| item.targets == [ARM.parse::<BootTarget>().unwrap()])
    );
}

#[test]
fn checks_visibility_and_required_chainload_fields() {
    let source = concat!(
        "timeout: no\n/Linux\nprotocol: linux\npath: boot():/vmlinuz\n",
        "/Typo\nprotocol: linux\nif_arch: x86-64 future\npath: boot():/vmlinuz\n",
        "/Wrong firmware\nprotocol: linux\nif_fw_type: EFI\n",
        "/Hidden\nprotocol: linux\nif_fw_type: BIOS\n",
        "/EFI\nprotocol: efi\n/Firmware\nprotocol: efi_boot_entry\n",
        "/BIOS\nprotocol: bios\ndrive: 1junk\npartition: rubbish\nmbr_id: 0x1234\n",
        "/GPT\nprotocol: bios\ngpt_uuid: nope\n",
    );
    let report = semantic(source, &[EFI]);
    assert_eq!(
        codes(&report),
        [
            "unknown_condition_value",
            "unknown_condition_value",
            "missing_required_option",
            "missing_required_option"
        ]
    );
    let bios = semantic(source, &[BIOS]);
    assert!(codes(&bios).contains(&"invalid_bios_guid"));
    assert_eq!(
        codes(&bios)
            .iter()
            .filter(|&&code| code == "bios_coordinate_coercion")
            .count(),
        2
    );
    assert!(
        diagnosis(&bios, "bios_mbr_id_coercion")
            .finding
            .message
            .ends_with("00000000")
    );
}

#[test]
fn checks_reader_uris_without_writer_or_host_assumptions() {
    let source = concat!(
        "timeout: no\nwallpaper: boot():/wall.png#abc\nwallpaper: boot():/fallback.png\n",
        "/Linux\nprotocol: linux\npath: hdd(1:2junk):/vmlinuz\n",
        "module_path: $uuid(736b5698-5ae1-4dff-be2c-ef8f44a61c52):/init.gz\n",
        "module_path: tftp(010.001.2.3):/init\nmodule_path: odd(2:):/init\n",
        "module_path: fslabel(DISK NAME):/init\nmodule_path: boot():/init#abc\n",
        "/Limine\nprotocol: limine\npath: boot():/kernel\nmodule_path: no-uri\n",
        "/Bad Kernel\nprotocol: linux\npath: $$boot():/vmlinuz\n",
        "/No Digest\nprotocol: linux\npath: boot():/vmlinuz\n",
    );
    let report = semantic(source, &[EFI]);
    assert_eq!(
        codes(&report),
        [
            "invalid_digest",
            "uri_coercion",
            "invalid_digest",
            "invalid_uri",
            "invalid_uri"
        ]
    );
    assert_eq!(report.diagnostics[0].finding.severity, Severity::Warning);
    assert!(
        report.diagnostics[1]
            .finding
            .message
            .contains("drive 1, partition 2")
    );
    assert!(
        report.diagnostics[2..]
            .iter()
            .all(|item| item.finding.severity == Severity::Error)
    );
    assert_eq!(
        authored(source, report.diagnostics[0].finding.span.unwrap()),
        "#abc"
    );
}

#[test]
fn distinguishes_required_and_kernel_dependent_device_trees() {
    let source = concat!(
        "timeout: no\n/Limine\nprotocol: limine\n",
        "path: boot():/kernel\ndtb_path: boot():/device.dtb#bad\n",
    );
    let report = semantic(source, &[ARM, "UEFI/riscv64/riscv64"]);
    let diagnostics: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|item| item.finding.code == "invalid_digest")
        .collect();
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(diagnostics[0].finding.severity, Severity::Warning);
    assert_eq!(diagnostics[0].targets, [ARM.parse::<BootTarget>().unwrap()]);
    assert!(
        diagnostics[0]
            .finding
            .message
            .contains("kernel needs this device tree")
    );
    assert_eq!(diagnostics[1].finding.severity, Severity::Error);
}

#[test]
fn selects_configured_and_implicit_autoboot_rows() {
    let menu = "/OSes\n//Arch/Kit#\nprotocol: linux\npath: boot():/one\n//Arch/Kit#\nprotocol: linux\npath: boot():/two\n";
    for (global, expected) in [
        ("", Some("autoboot_unavailable")),
        ("timeout: 0\n", Some("autoboot_unavailable")),
        ("timeout: no\n", None),
        ("default_entry: 1\n", Some("autoboot_unavailable")),
        ("default_entry: 2\n", Some("unresolved_default")), // First directory is collapsed.
        ("default_entry: OSes\n", Some("autoboot_unavailable")),
        ("default_entry: OSes/Arch\\/Kit\\##1\n", None),
        (
            "default_entry: OSes/Arch\\/Kit\\##2\ntimeout: no\n",
            Some("unresolved_default"),
        ),
        ("default_entry: 0\n", Some("unresolved_default")),
    ] {
        let source = format!("{global}{menu}");
        assert_eq!(
            codes(&semantic(&source, &[EFI])),
            expected.into_iter().collect::<Vec<_>>(),
            "{global}"
        );
    }
    let leaf = "/Linux\nprotocol: linux\npath: boot():/vmlinuz\n";
    assert!(semantic(leaf, &[EFI]).diagnostics.is_empty());
    let expanded = format!("default_entry: 2\n{}", menu.replacen("/OSes", "/+OSes", 1));
    assert!(semantic(&expanded, &[EFI]).diagnostics.is_empty());
}

#[test]
fn configured_selector_uses_the_loader_index_width() {
    for selector in ["4294967297", "Linux#4294967296"] {
        let source =
            format!("default_entry: {selector}\n/Linux\nprotocol: linux\npath: boot():/vmlinuz\n");
        assert!(semantic(&source, &[IA32]).diagnostics.is_empty());
        assert_eq!(codes(&semantic(&source, &[EFI])), ["unresolved_default"]);
    }
}

#[test]
fn aggregates_only_equivalent_target_findings() {
    let source = concat!(
        "timeout: no\nwallpaper: boot():/wall#bad\n/Linux\nprotocol: linux\n",
        "path: ${FW_TYPE}():/vmlinuz\n",
    );
    let report = semantic(source, &[BIOS, EFI, EFI]);
    assert_eq!(
        codes(&report),
        [
            "invalid_digest",
            "invalid_uri",
            "invalid_uri",
            "no_bootable_entries"
        ]
    );
    for code in ["invalid_digest", "no_bootable_entries"] {
        assert_eq!(diagnosis(&report, code).targets.len(), 2);
    }
    assert!(report.diagnostics[1].finding.message.contains("UEFI"));
    assert!(report.diagnostics[2].finding.message.contains("BIOS"));
}

#[test]
fn reports_expansion_overflow_and_continues_other_targets() {
    let large = "Z".repeat(2047);
    let modules = "${BIG}".repeat(8190);
    let base = 8190 * 2047;
    let tail = "${LOADER_ARCH}".repeat((16 * 1024 * 1024 - base - 128) / 5);
    let source =
        format!("${{BIG}}={large}\n# {modules}{tail}\ntimeout: no\n/Entry\nprotocol: invalid\n");
    assert!(source.len() < 1024 * 1024);
    let report = semantic(&source, &[EFI, IA32]);
    let overflow = diagnosis(&report, "expansion_failed");
    assert_eq!(overflow.targets, [EFI.parse::<BootTarget>().unwrap()]);
    assert_eq!(
        authored(&source, overflow.finding.span.unwrap()),
        "${LOADER_ARCH}"
    );
    assert_eq!(
        diagnosis(&report, "unsupported_protocol").targets,
        [IA32.parse::<BootTarget>().unwrap()]
    );
}

#[test]
fn lints_verified_scope_cardinality_and_bindings() {
    let source = concat!(
        "timeout: 300s\nwallpaper: boot():/one\nwallpaper: boot():/two\n",
        "/Limine\nprotocol: limine\npath: boot():/kernel\nkernel_path: invalid\n",
        "module_string: unbound\nmodule_path: boot():/one\nmodule_cmdline: shadowed\n",
        "module_string: bound\nmodule_path: boot():/two\nmodule_cmdline: bound\n",
        "timeout: no\nimage_path: ignored\nBOOTS_MADE_UP: extension\nbootsmith_machine_id: metadata\n",
    );
    let report = semantic(source, &[EFI]);
    assert_eq!(
        codes(&report),
        [
            "timeout_coercion",
            "shadowed_option",
            "unbound_module_string",
            "shadowed_option",
            "ignored_option",
            "ignored_option"
        ]
    );
    let option = &diagnosis(&report, "shadowed_option").finding;
    assert!(
        option
            .related
            .iter()
            .any(|related| related.label == "effective option"
                && authored(source, related.span) == "path")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .all(|item| item.finding.severity == Severity::Warning)
    );

    let mut many = String::from("timeout: no\n/Limine\nprotocol: limine\npath: boot():/kernel\n");
    for _ in 0..8000 {
        many.push_str("module_path: boot():/mod\nmodule_string: bound\n");
    }
    assert!(semantic(&many, &[EFI]).diagnostics.is_empty());
}
