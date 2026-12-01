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
