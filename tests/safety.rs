#[test]
fn image_output_guards() {
    let status = std::process::Command::new("python3")
        .args([
            "tests/safety.py",
            option_env!("CARGO_BIN_EXE_necrofs").unwrap_or(""),
        ])
        .status()
        .expect("run the Python safety gate");
    assert!(status.success());
}

#[test]
fn gate_checks_notice_invalid_inputs() {
    assert!(
        std::process::Command::new("python3")
            .arg("tests/gate_checks.py")
            .status()
            .expect("run gate checks")
            .success()
    );
}

#[test]
fn fixture_generator_refuses_root_before_setup() {
    use std::{fs, process::Command};
    let tmp = tempfile::tempdir().unwrap();
    let scripts = tmp.path().join("scripts");
    fs::create_dir(&scripts).unwrap();
    let generator = scripts.join("make_recovery_fixtures.sh");
    fs::copy("scripts/make_recovery_fixtures.sh", &generator).unwrap();
    fs::write(scripts.join("private_loop.sh"), "exit 42\n").unwrap();
    let out = Command::new("bash")
        .args(["-c", "id() { echo 0; }; export -f id; bash \"$1\"", "_"])
        .arg(generator)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ordinary user"));
}
