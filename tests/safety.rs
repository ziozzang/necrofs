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
