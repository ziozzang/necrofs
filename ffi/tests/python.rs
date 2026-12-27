//! Runs the Python binding tests (`python/tests`) against the shared library Cargo just
//! built, on freshly written synthetic GPT/FAT32 and Ext4 images. Uses pytest when it is
//! installed and the standard library's unittest otherwise. Skips with a message when no
//! Python 3 interpreter exists.

mod support;

use std::process::Command;

fn python() -> Option<String> {
    for candidate in ["python3", "python"] {
        let ok = Command::new(candidate)
            .args([
                "-c",
                "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn has_pytest(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import pytest"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn python_bindings_pass_their_tests() {
    let Some(python) = python() else {
        eprintln!("SKIP python_bindings_pass_their_tests: no Python 3.8+ interpreter was found");
        return;
    };
    let lib = support::cdylib_path();
    assert!(lib.is_file(), "shared library missing at {}", lib.display());
    let root = support::workspace_root();

    // The Python package follows the crate version.
    let pyproject = std::fs::read_to_string(root.join("python/pyproject.toml")).unwrap();
    assert!(
        pyproject.contains(&format!("version = \"{}\"", env!("CARGO_PKG_VERSION"))),
        "python/pyproject.toml version must equal {}",
        env!("CARGO_PKG_VERSION")
    );
    let init = std::fs::read_to_string(root.join("python/necrofs/__init__.py")).unwrap();
    assert!(init.contains(&format!("__version__ = \"{}\"", env!("CARGO_PKG_VERSION"))));

    let dir = tempfile::tempdir().unwrap();
    let fixtures = support::write_fixtures(dir.path());
    let manifest = fixtures.write_manifest(dir.path());

    let pytest = has_pytest(&python);
    let mut cmd = Command::new(&python);
    if pytest {
        cmd.args([
            "-m",
            "pytest",
            "-v",
            "-rs",
            "-p",
            "no:cacheprovider",
            "python/tests",
        ]);
    } else {
        cmd.args(["-m", "unittest", "discover", "-v", "-s", "python/tests"]);
    }
    let out = cmd
        .current_dir(&root)
        .env("NECROFS_LIB", &lib)
        .env("NECROFS_TEST_FIXTURES", &manifest)
        .env("NECROFS_TEST_STRICT", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONPATH", root.join("python"))
        .env("TMPDIR", dir.path())
        .output()
        .expect("run the Python tests");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("{stdout}\n{stderr}");
    assert!(
        out.status.success(),
        "Python tests failed:\n{stdout}\n{stderr}"
    );
    let text = format!("{stdout}\n{stderr}");
    if pytest {
        assert!(
            text.contains(" passed") && !text.contains("skipped") && !text.contains("failed"),
            "every Python test must run and pass:\n{text}"
        );
    } else {
        assert!(
            text.contains("\nOK") && !text.contains("skipped"),
            "every Python test must run and pass:\n{text}"
        );
    }
    let ran: usize = if pytest {
        text.lines()
            .filter_map(|l| {
                let (count, _) = l.trim_matches('=').trim().split_once(" passed")?;
                count.trim().rsplit(' ').next()?.parse().ok()
            })
            .next_back()
            .unwrap_or(0)
    } else {
        text.lines()
            .filter_map(|l| l.strip_prefix("Ran ")?.split(' ').next()?.parse().ok())
            .next_back()
            .unwrap_or(0)
    };
    println!("Python tests run and passed: {ran}");
    assert!(
        ran >= 12,
        "expected at least 12 Python tests, saw {ran}:\n{text}"
    );
}
