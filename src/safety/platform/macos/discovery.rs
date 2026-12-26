//! List disks from the I/O Registry without opening any of them.
use super::{iokit, rules};
use crate::{error::Result, safety::platform::Device};

/// Return every disk and partition once, optionally only those attached through USB.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    Ok(rules::list(&iokit::media(), usb_only))
}
