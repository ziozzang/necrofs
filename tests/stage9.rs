#[test]
fn lone_ext3_pointer_needs_a_matching_file_length() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage9.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run ext3 indirect block fixture")
            .success()
    );
}
