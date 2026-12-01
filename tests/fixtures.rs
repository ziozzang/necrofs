use std::process::Command;

#[test]
fn fixed_images() {
    let status = Command::new("python3")
        .args([
            "tests/fixed_images.py",
            option_env!("CARGO_BIN_EXE_necrofs").unwrap_or(""),
        ])
        .status()
        .expect("run the Python fixture harness");
    assert!(status.success(), "fixed image gate failed");
}
