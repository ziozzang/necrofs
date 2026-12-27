mod agent;
mod catalog;
mod check;
mod cli;
mod clone;
mod disk;
mod error;
mod export;
mod forensics;
mod fs_btrfs;
mod fs_ext;
mod fs_f2fs;
mod fs_fat;
mod fs_mac;
mod fs_ntfs;
mod fs_write;
mod fs_xfs;
mod image;
// The command-line entry for every operating system. It keeps its first name because
// several branches of work touch it at once.
mod linux_app;
mod match_path;
mod part;
mod part_resize;
mod progress;
mod recover;
mod safety;
mod schema;
mod smart;
mod tui;
mod update;
mod wipe;
pub(crate) use linux_app::json;

fn main() -> std::process::ExitCode {
    linux_app::run()
}
