#[test]
fn synthetic_journal_variants() {
    let status = std::process::Command::new("python3")
        .args(["tests/synthetic_journal.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}
