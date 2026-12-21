//! Separate integration process because child subreaping is process-wide.
use rustix::process::{self, Pid, Signal, WaitOptions};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    time::Duration,
};

#[test]
fn interrupted_update_does_not_reclaim_an_orphaned_generator() {
    process::set_child_subreaper(Some(process::getpid())).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let kernel = root.join("modules/6.1");
    fs::create_dir_all(&kernel).unwrap();
    fs::write(kernel.join("pkgbase"), "linux").unwrap();
    fs::write(kernel.join("vmlinuz"), "linux").unwrap();
    fs::write(root.join("settings.toml"),"[hook]\nmodules='modules'\ngroup='Trial'\ncmdline='rw'\ngenerator='booster'\nmachine='1234567890abcdef1234567890abcdef'\n").unwrap();
    for (name, script) in [
        ("pacman", r#"echo "linux $ROOT/modules/6.1/pkgbase""#),
        (
            "booster",
            r#"if test -f "$ROOT/pause"; then
echo "$TMPDIR" > "$ROOT/work"
echo $$ > "$ROOT/pid"
exec /bin/sleep 15
fi
for destination do :; done
printf initrd > "$destination""#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cli = |action: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_limine-bootsmith"));
        command
            .arg(action)
            .arg("--settings")
            .arg(root.join("settings.toml"))
            .env("ROOT", root)
            .env("PATH", root)
            .env("LIMINE_BOOTSMITH_OUTPUT_DIR", root.join("trial"));
        command
    };
    assert!(cli("update").output().unwrap().status.success());
    fs::write(root.join("pause"), "").unwrap();
    let mut parent = cli("update")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = (0..500).find_map(|_| {
        std::thread::sleep(Duration::from_millis(10));
        fs::read_to_string(root.join("pid"))
            .ok()?
            .trim()
            .parse()
            .ok()
            .and_then(Pid::from_raw)
    });
    parent.kill().unwrap();
    parent.wait().unwrap();
    let pid = pid.expect("generator failed to start");
    let cleanup = || cli("cleanup").args(["--all", "--json"]).output();
    let blocked = cleanup();
    let work = fs::read_to_string(root.join("work")).unwrap();
    let scratch = std::path::Path::new(work.trim());
    let preserved = scratch.exists();
    process::kill_process(pid, Signal::KILL).unwrap();
    process::waitpid(Some(pid), WaitOptions::empty()).unwrap();
    let blocked = blocked.unwrap();
    let text = String::from_utf8_lossy(&blocked.stdout);
    assert!(
        !blocked.status.success() && text.contains("cannot confirm generator"),
        "{text}"
    );
    assert!(preserved);
    let retry = cleanup().unwrap();
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stdout)
    );
    assert!(!scratch.exists());
}
