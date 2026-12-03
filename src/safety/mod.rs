pub(crate) mod platform;
pub(crate) mod reader;

#[cfg(target_os = "linux")]
pub(crate) use platform::linux::guard;
