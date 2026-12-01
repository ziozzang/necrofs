#[test]
fn recovered_content_and_provenance() {
    let status = std::process::Command::new("python3")
        .args(["tests/recovery.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}
