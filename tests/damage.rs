#[test]
fn damaged_content_and_catalog_identity() {
    let status = std::process::Command::new("python3")
        .args(["tests/recovery_damage.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}
