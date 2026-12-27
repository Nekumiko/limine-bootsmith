mod cli;

pub fn run(host: limine_bootsmith_system::application::Host) -> std::process::ExitCode {
    cli::run(host)
}
