#[test]
fn name_evidence_on_unmounted_images() {
    let status = std::process::Command::new("python3")
        .args(["tests/stage8_names.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run name recovery oracle");
    assert!(status.success());
}
