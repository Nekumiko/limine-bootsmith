//! Generate section 8 from the same scoped command tree as the executable.
use std::fmt::Write;
use std::fs;
use std::path::PathBuf;

use clap::Command;

#[allow(dead_code)]
#[path = "../src/cli/args.rs"]
mod args;

const NAME: &str = "limine-bootsmith";

fn escape(text: &str) -> String {
    text.replace('\\', "\\e").replace('-', "\\-")
}

fn children(cmd: &Command) -> impl Iterator<Item = &Command> {
    cmd.get_subcommands()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
}

fn usage(cmd: &Command) -> String {
    let line = cmd.clone().render_usage().to_string();
    escape(line.strip_prefix("Usage: ").unwrap()).replace('|', " | ")
}

fn options(page: &mut String, cmd: &Command, parent: Option<&Command>) {
    for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
        if parent.is_some_and(|p| p.get_arguments().any(|a| a.get_id() == arg.get_id())) {
            continue;
        }
        let short = arg
            .get_short()
            .map_or_else(String::new, |s| format!("-{s}, "));
        let label = escape(&format!("{short}{arg}"));
        let mut help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
        let choices = arg
            .get_possible_values()
            .into_iter()
            .filter(|v| !v.is_hide_set())
            .map(|v| v.get_name().to_owned())
            .collect::<Vec<_>>();
        if !choices.is_empty() {
            write!(help, ". Choices: {}", choices.join(", ")).unwrap();
        }
        if arg.get_action().takes_values()
            && let Some(value) = arg.get_default_values().first()
        {
            write!(help, ". Default: {}", value.to_string_lossy()).unwrap();
        }
        assert!(!help.is_empty(), "missing help for {arg}");
        writeln!(
            page,
            ".TP\n.B {label}\n{}.",
            escape(help.trim_end_matches('.'))
        )
        .unwrap();
    }
}

fn subcommands(page: &mut String, cmd: &Command, parent: &Command) {
    for child in children(cmd) {
        if children(child).next().is_some() {
            subcommands(page, child, parent);
            continue;
        }
        let path = child
            .get_bin_name()
            .unwrap()
            .strip_prefix("limine-bootsmith ")
            .unwrap();
        writeln!(
            page,
            ".SS {}\n.B {}\n.PP\n{}.",
            escape(path),
            usage(child),
            escape(&child.get_about().unwrap().to_string())
        )
        .unwrap();
        options(page, child, Some(parent));
    }
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("output directory"));
    fs::create_dir_all(&root).unwrap();
    let mut cli = args::scoped_command().name(NAME).bin_name(NAME);
    cli.build();
    let source = include_str!("../../../man/commands.txt");
    let mut index = String::new();
    for cmd in children(&cli).chain(std::iter::once(&cli)) {
        let key = cmd.get_name();
        let main = key == NAME;
        let name = if main {
            NAME.into()
        } else {
            format!("{NAME}-{key}")
        };
        let about = cmd.get_about().unwrap().to_string();
        let summary = about.split(". ").next().unwrap();
        let mut page = format!(
            ".TH {} 8 \"{}\" \"Bootsmith {}\" \"System Administration\"\n.SH NAME\n{} \\- {}\n.SH SYNOPSIS\n.B {}\n.SH DESCRIPTION\n",
            name.to_uppercase(),
            include_str!("../../../man/date").trim(),
            env!("CARGO_PKG_VERSION"),
            escape(&name),
            escape(summary),
            usage(cmd)
        );
        let mut examples = vec![];
        if main {
            page.push_str("Use config for standalone files and menu for the installed menu.\nDeployment operations normally require root. Place deployment options after the command.\n.SH COMMANDS\n");
            page.push_str(&index);
            examples.push("menu list");
        } else {
            writeln!(index, ".TP\n.B {}(8)\n{}.", escape(&name), escape(summary)).unwrap();
            let block = source
                .split_once(&format!("[{key}]\n"))
                .expect("missing command manual")
                .1
                .split("\n\n")
                .next()
                .unwrap();
            for line in block.lines() {
                if let Some(example) = line.strip_prefix('>') {
                    let invocation = std::iter::once(NAME).chain(example.split_whitespace());
                    if let Err(error) = cli.clone().try_get_matches_from(invocation) {
                        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp, "{error}");
                    }
                    examples.push(example);
                } else {
                    writeln!(page, "{}", escape(line)).unwrap();
                }
            }
        }
        if !main && children(cmd).next().is_some() {
            page.push_str(".SH COMMANDS\n");
            subcommands(&mut page, cmd, cmd);
        }
        page.push_str(".SH OPTIONS\n");
        options(&mut page, cmd, None);
        page.push_str(".SH EXIT STATUS\n0 on success, 1 on failure or incomplete work, 2 for invalid usage.\n");
        if matches!(key, "menu" | "config" | NAME) {
            page.push_str(
                "For fmt \\-\\-check, 1 means formatting differs and 2 means an error occurred.\n",
            );
        }
        if key != "config" {
            page.push_str(".SH ENVIRONMENT\n.TP\n.B LIMINE_BOOTSMITH_OUTPUT_DIR\nRedirect supported operations to a local test tree. Installation and package hooks reject this mode.\n.SH FILES\n.TP\n.I /etc/limine\\-bootsmith/settings.toml\nOptional settings for deployment and builds.\n");
        }
        page.push_str(".SH EXAMPLES\n.EX\n");
        for example in examples {
            writeln!(page, "{}", escape(&format!("{NAME} {example}"))).unwrap();
        }
        page.push_str(".EE\n.SH SEE ALSO\n");
        let mut related = vec!["-settings(5)", "-hooks(7)", "-recovery(7)"];
        if main || key == "deploy" {
            related.insert(0, "-manifest(5)");
        }
        if !main {
            related.push("(8)");
        }
        let refs = related
            .into_iter()
            .map(|suffix| escape(&format!("{NAME}{suffix}")))
            .collect::<Vec<_>>();
        writeln!(page, "{}", refs.join(", ")).unwrap();
        fs::write(root.join(format!("{name}.8")), page).unwrap();
    }
}
