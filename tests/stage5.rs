#[test]
fn stage5_image_gates() {
    for scenario in ["S2", "S3", "S7", "ext3"] {
        assert!(
            std::process::Command::new("python3")
                .args(["tests/stage5.py", env!("CARGO_BIN_EXE_necrofs"), scenario])
                .status()
                .expect("run stage 5 gate")
                .success(),
            "{scenario}"
        );
    }
}

#[test]
fn uninitialized_group_keeps_backup_metadata_out_of_carves() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage5_bitmap.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run bitmap and HDF5 gate")
            .success()
    );
}

#[test]
fn inference_limits_preserve_catalog_and_dump() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage5_limits.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run inference limit and collision gate")
            .success()
    );
}
