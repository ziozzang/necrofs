#[test]
fn damaged_content_and_catalog_identity() {
    let status = std::process::Command::new("python3")
        .args(["tests/recovery_damage.py", env!("CARGO_BIN_EXE_necrofs")])
        .status()
        .expect("run the journal oracle");
    assert!(status.success());
}

#[test]
fn damaged_latest_inode_reuse_and_text_eof_stay_unverified() {
    assert!(
        std::process::Command::new("python3")
            .args(["tests/confidence.py", env!("CARGO_BIN_EXE_necrofs")])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn incomplete_or_stale_content_stays_unverified() {
    assert!(
        std::process::Command::new("python3")
            .args([
                "tests/export_confidence.py",
                env!("CARGO_BIN_EXE_necrofs"),
                "content"
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn unexpected_journal_magic_reduces_confidence() {
    assert!(
        std::process::Command::new("python3")
            .args([
                "tests/export_confidence.py",
                env!("CARGO_BIN_EXE_necrofs"),
                "journal"
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn a_later_bitmap_must_rule_out_intervening_use() {
    assert!(
        std::process::Command::new("python3")
            .args([
                "tests/export_confidence.py",
                env!("CARGO_BIN_EXE_necrofs"),
                "bitmap"
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn missing_death_and_linked_truncate_limit_confidence() {
    assert!(
        std::process::Command::new("python3")
            .args([
                "tests/export_confidence.py",
                env!("CARGO_BIN_EXE_necrofs"),
                "interval"
            ])
            .status()
            .unwrap()
            .success()
    );
}
