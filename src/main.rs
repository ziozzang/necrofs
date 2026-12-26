// Keep the shared input contract type-checked on placeholder targets while the
// recovery commands that consume it are still Linux-only.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod error;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod safety;

#[cfg(target_os = "linux")]
mod agent;
// The command line starts using this in the next change.
#[cfg(target_os = "linux")]
mod catalog;
#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod disk;
#[cfg(target_os = "linux")]
mod export;
#[cfg(target_os = "linux")]
mod fs_ext;
#[cfg(target_os = "linux")]
mod linux_app;
#[cfg(target_os = "linux")]
mod progress;
#[cfg(target_os = "linux")]
mod recover;
#[cfg(target_os = "linux")]
mod schema;
#[cfg(target_os = "linux")]
pub(crate) use linux_app::json;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_app::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("necrofs: {}", safety::platform::unsupported());
    std::process::ExitCode::FAILURE
}
