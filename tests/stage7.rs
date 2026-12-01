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
