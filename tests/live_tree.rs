#[test]
fn pre_deletion_paths_maps_and_bytes() {
    let status = std::process::Command::new("python3")
        .args(["tests/live_tree.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the live tree oracle");
    assert!(status.success());
}
