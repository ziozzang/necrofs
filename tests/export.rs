#[test]
fn disk_export_contract() {
    let status = std::process::Command::new("python3")
        .args(["tests/export.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run disk export oracle");
    assert!(status.success());
}

#[test]
fn help_matches_the_cli_manual() {
    use std::process::Command;
    for name in ["root", "inspect", "journal", "timeline", "scan", "dump"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_necrofs"));
        if name != "root" {
            cmd.arg(name);
        }
        let help = cmd.arg("--help").output().unwrap();
        assert!(help.status.success());
        assert_eq!(
            String::from_utf8(help.stdout)
                .unwrap()
                .lines()
                .map(str::trim_end)
                .collect::<Vec<_>>()
                .join("\n"),
            std::fs::read_to_string(format!("tests/help/{name}.txt"))
                .unwrap()
                .trim_end(),
            "{name} --help"
        );
    }
}
