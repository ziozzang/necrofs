#[test]
fn historical_paths_maps_and_sizes() {
    let status = std::process::Command::new("python3")
        .args(["tests/journal.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}
