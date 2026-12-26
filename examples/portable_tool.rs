//! Helper for the scripts that try necrofs on a real Windows or macOS machine.
//!
//!   portable_tool make-disk <out> [--vhd] [--pad-mib N] [--headless]
//!       Write a whole-disk image with a GPT: partition 1 is empty, partition 2 holds
//!       the stored Ext4 fixture with deleted files. `--vhd` appends the footer that
//!       lets Windows attach it. `--pad-mib` adds zero-filled space after the
//!       filesystem, so that reading the disk takes long enough to unplug it.
//!       `--headless` writes no partition table and erases the primary superblock of
//!       another fixture that has backup superblocks.
//!   portable_tool verify <dump folder> [--headless]
//!       Compare every recovered file with the fixture's recorded SHA-256.
//!   portable_tool sha256 <file>
#[path = "../tests/support/mod.rs"]
mod support;
use std::{fs, io::Write, path::Path, process::ExitCode};
use support::MIB;

const FIXTURE: &str = "images/F1/deleted.img.zst";
const EXPECTED: &str = "images/F1/expected.json";
/// One-kilobyte blocks give several block groups, and so backup superblocks.
const HEADLESS: &str = "images/F2/deleted.img.zst";
const HEADLESS_EXPECTED: &str = "images/F2/expected.json";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let text: Vec<&str> = args.iter().map(String::as_str).collect();
    match text.as_slice() {
        ["make-disk", out, options @ ..] => {
            let mut pad = 0usize;
            let mut vhd = false;
            let mut headless = false;
            let mut rest = options.iter();
            while let Some(option) = rest.next() {
                match *option {
                    "--vhd" => vhd = true,
                    "--headless" => headless = true,
                    "--pad-mib" => {
                        pad = rest
                            .next()
                            .and_then(|n| n.parse::<usize>().ok())
                            .expect("--pad-mib needs a number")
                            * MIB
                    }
                    other => panic!("unknown option {other}"),
                }
            }
            let mut filesystem = support::fixture(if headless { HEADLESS } else { FIXTURE });
            let total = 2 * MIB + filesystem.len() + pad + MIB;
            let empty = vec![0u8; MIB / 2];
            let disk = if headless {
                filesystem[1024..2048].fill(0);
                let mut disk = vec![0u8; total];
                disk[2 * MIB..2 * MIB + filesystem.len()].copy_from_slice(&filesystem);
                disk
            } else {
                support::gpt_disk(
                    total,
                    &[
                        (MIB, &empty, "empty"),
                        (2 * MIB, &filesystem, "deleted-files"),
                    ],
                )
            };
            let mut file = fs::File::create(out).expect("create the image");
            file.write_all(&disk).expect("write the image");
            if vhd {
                file.write_all(&support::vhd_footer(total as u64))
                    .expect("write the VHD footer");
            }
            println!(
                "{out}: {total} bytes, the filesystem at byte {} holds {} bytes",
                2 * MIB,
                filesystem.len()
            );
            ExitCode::SUCCESS
        }
        ["verify", dump, options @ ..] => {
            let files = support::expected(match options {
                ["--headless"] => HEADLESS_EXPECTED,
                [] => EXPECTED,
                other => panic!("unknown options {other:?}"),
            });
            let count = support::verify_dump(Path::new(dump), &files);
            println!("{count} recovered files match their recorded SHA-256");
            ExitCode::SUCCESS
        }
        ["sha256", file] => {
            println!("{}", support::sha256_file(Path::new(file)));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: portable_tool make-disk <out> [--vhd] [--pad-mib N] [--headless] | verify <dump> [--headless] | sha256 <file>"
            );
            ExitCode::from(2)
        }
    }
}
