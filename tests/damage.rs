#[test]
fn damaged_content_and_catalog_identity() {
    let status = std::process::Command::new("python3")
        .args(["tests/recovery_damage.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}

#[test]
fn damaged_latest_inode_reuse_and_text_eof_stay_unverified() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/confidence.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .unwrap()
            .success()
    );
}
