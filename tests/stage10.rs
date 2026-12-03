#[test]
fn time_arrays_are_carved_to_the_declared_length() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/stage10.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .expect("run NPY time array fixture")
            .success()
    );
}
