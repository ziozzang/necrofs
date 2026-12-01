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
