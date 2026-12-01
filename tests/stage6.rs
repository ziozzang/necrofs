#[test]
fn stage6_images() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage6.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run stage 6 gates")
            .success()
    );
}

#[test]
fn supporting_traces() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage6_traces.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run stage 6 trace gate")
            .success()
    );
}

#[test]
fn git_carving_after_stage5_limits() {
    assert!(
        std::process::Command::new("python3")
            .args([
                "tests/stage6_carve_overlap.py",
                env!("CARGO_BIN_EXE_necrofs")
            ])
            .status()
            .expect("run Git carving image regressions")
            .success()
    );
}

#[test]
fn disk_image_preserves_mixed_auxiliary_and_journal_candidates() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage6_disk.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run mixed disk image test")
            .success()
    );
}
