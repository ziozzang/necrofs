//! Builds `ffi/tests/c/smoke.c` with the system C compiler against the static library and
//! runs it on a synthetic GPT/FAT32 disk. Skips with a message when no C compiler exists.

mod support;

use std::path::Path;
use std::process::Command;

/// Extra libraries a static Rust library needs from the platform (what
/// `rustc --print native-static-libs` reports for this crate).
fn platform_libs() -> &'static [&'static str] {
    if cfg!(target_os = "macos") {
        &[
            "-framework",
            "CoreFoundation",
            "-framework",
            "IOKit",
            "-liconv",
            "-lSystem",
            "-lc",
            "-lm",
        ]
    } else {
        &[
            "-lgcc_s",
            "-lutil",
            "-lrt",
            "-lpthread",
            "-lm",
            "-ldl",
            "-lc",
        ]
    }
}

fn compiler() -> Option<String> {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_owned());
    match Command::new(&cc).arg("--version").output() {
        Ok(out) if out.status.success() => Some(cc),
        _ => None,
    }
}

#[test]
fn c_program_links_the_static_library() {
    if !cfg!(unix) {
        eprintln!(
            "SKIP c_program_links_the_static_library: the C smoke test runs on Linux and macOS only"
        );
        return;
    }
    let Some(cc) = compiler() else {
        eprintln!("SKIP c_program_links_the_static_library: no C compiler (`cc` or $CC) was found");
        return;
    };
    let staticlib = support::staticlib_path();
    assert!(
        staticlib.is_file(),
        "static library missing at {}",
        staticlib.display()
    );
    let ffi = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = tempfile::tempdir().unwrap();
    let fx = support::write_fixtures(&dir.path().join("images"));
    let exe = dir.path().join("necrofs_smoke");
    let out = Command::new(&cc)
        .arg("-std=c99")
        .args(["-Wall", "-Wextra", "-Werror"])
        .arg("-I")
        .arg(ffi.join("include"))
        .arg(ffi.join("tests/c/smoke.c"))
        .arg(&staticlib)
        .args(platform_libs())
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("run the C compiler");
    assert!(
        out.status.success(),
        "C compile/link failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let target = dir.path().join("recovered");
    let run = Command::new(&exe)
        .arg(&fx.fat32.path)
        .arg(&target)
        .output()
        .expect("run the C smoke program");
    let stdout = String::from_utf8_lossy(&run.stdout);
    println!("{stdout}");
    assert!(
        run.status.success() && stdout.contains("all steps passed"),
        "C smoke test failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let steps = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(steps, 13, "every C step reported ok:\n{stdout}");
    assert_eq!(
        std::fs::read(target.join("report.pdf")).unwrap(),
        fx.fat32.live.data
    );
}
