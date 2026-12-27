//! Write the synthetic GPT/FAT32 and Ext4 test images plus `fixtures.json` into a folder,
//! for running the Python tests by hand:
//!
//! ```sh
//! cargo build -p necrofs-ffi
//! cargo run -p necrofs-ffi --example ffi_fixtures -- /tmp/necrofs-fixtures
//! NECROFS_LIB=target/debug/libnecrofs_ffi.so \
//! NECROFS_TEST_FIXTURES=/tmp/necrofs-fixtures/fixtures.json \
//!     python3 -m pytest python/tests
//! ```

#[path = "../tests/support/mod.rs"]
mod support;

fn main() {
    let Some(dir) = std::env::args_os().nth(1) else {
        eprintln!("usage: ffi_fixtures <output-folder>");
        std::process::exit(2);
    };
    let dir = std::path::PathBuf::from(dir);
    let fixtures = support::write_fixtures(&dir);
    let manifest = fixtures.write_manifest(&dir);
    println!("NECROFS_LIB={}", support::cdylib_path().display());
    println!("NECROFS_TEST_FIXTURES={}", manifest.display());
}
