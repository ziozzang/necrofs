#[test]
fn agent_plan_recovers_an_s1_image() {
    let status = std::process::Command::new("python3")
        .args(["tests/stage7_agent.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run generated plan oracle");
    assert!(status.success());
}

#[test]
fn checksum_name_evidence_matches_only_its_file() {
    let status = std::process::Command::new("python3")
        .args(["tests/stage7_names.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run checksum name oracle");
    assert!(status.success());
}

#[test]
fn fixed_images_meet_recovery_acceptance_criteria() {
    let status = std::process::Command::new("python3")
        .args(["tests/stage7_acceptance.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run fixed image acceptance tests");
    assert!(status.success());
}

#[test]
fn dump_rejects_unsafe_targets_and_checks_written_bytes() {
    let status = std::process::Command::new("python3")
        .args(["tests/stage7_safety.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run dump safety checks");
    assert!(status.success());
}
