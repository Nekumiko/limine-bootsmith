//! Subprocess entry point for integration tests that need a synthetic host.
use limine_bootsmith_system::application::Host;

fn main() -> std::process::ExitCode {
    assert!(std::env::var_os("BOOTSMITH_CLI_FIXTURE").is_some());
    limine_bootsmith::run(Host::Offline {
        machine: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        name: "Demo Linux",
        cpu_vendor: || Some("GenuineIntel".into()),
    })
}
