#[test]
fn journal_estimate_progress_and_catalog_isolation() {
    let status = std::process::Command::new("python3")
        .args(["tests/quick.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run quick scan on disposable evidence");
    assert!(status.success());
}
