#[test]
fn active_journal_overrides_stale_home_bitmap() {
    let status = std::process::Command::new("python3")
        .args(["tests/dirty_overlay.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}
