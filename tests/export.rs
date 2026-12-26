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
    let mut settings = insta::Settings::clone_current();
    settings.set_snapshot_path("help");
    settings.set_prepend_module_to_snapshot(false);
    settings.set_omit_expression(true);
    let _settings = settings.bind_to_scope();
    for name in [
        "root",
        "tui",
        "devices",
        "inspect",
        "journal",
        "timeline",
        "scan",
        "dump",
        "filter",
        "plan",
        "doctor",
        "schema",
        "explain",
        "agent-guide",
        "help",
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_necrofs"));
        if name != "root" {
            cmd.arg(name);
        }
        let help = cmd
            .arg(if name == "help" { "help" } else { "--help" })
            .output()
            .unwrap();
        assert!(help.status.success());
        let text = String::from_utf8(help.stdout).unwrap();
        let normalized = text
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n");
        insta::assert_snapshot!(name, normalized);
    }
}
