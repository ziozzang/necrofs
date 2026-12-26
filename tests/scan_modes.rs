#[test]
fn quick_and_full_scans_agree_and_describe_their_coverage() {
    let status = std::process::Command::new("python3")
        .args(["tests/scan_modes.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the scan mode gate");
    assert!(status.success());
}
