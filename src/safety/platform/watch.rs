//! Notice disks being plugged in and pulled out, the same way on every system.
//!
//! The list of disks is simply read again at a short interval and compared with the
//! previous one. Listing reads only what the operating system already knows about each
//! disk. It does not read disk contents and does not spin a sleeping disk up.
use super::Device;
use crate::error::Result;
use std::time::Duration;

/// How often a caller should call [`DiskWatch::poll`].
pub(crate) const INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DiskEvent {
    Arrived(Device),
    Left(Device),
}

/// Remembers the last listing and reports what changed since.
pub(crate) struct DiskWatch {
    known: Vec<Device>,
    usb_only: bool,
}

impl DiskWatch {
    /// Take the first listing. Disks already present are returned by `current`, not as events.
    pub(crate) fn start(usb_only: bool) -> Result<Self> {
        Ok(Self {
            known: super::devices(usb_only)?,
            usb_only,
        })
    }

    /// The disks seen by the latest listing.
    pub(crate) fn current(&self) -> &[Device] {
        &self.known
    }

    /// List again and return the disks that left and arrived. Fails when listing fails.
    pub(crate) fn poll(&mut self) -> Result<Vec<DiskEvent>> {
        let now = super::devices(self.usb_only)?;
        Ok(self.update(now))
    }

    /// Compare a new listing with the remembered one. A disk whose path is reused by a
    /// different disk (other size, model or serial) is reported as left and arrived.
    pub(crate) fn update(&mut self, now: Vec<Device>) -> Vec<DiskEvent> {
        let mut events: Vec<_> = self
            .known
            .iter()
            .filter(|old| !now.contains(old))
            .cloned()
            .map(DiskEvent::Left)
            .collect();
        events.extend(
            now.iter()
                .filter(|new| !self.known.contains(new))
                .cloned()
                .map(DiskEvent::Arrived),
        );
        self.known = now;
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(path: &str, serial: &str, size: u64) -> Device {
        Device {
            source: path.into(),
            kind: "disk",
            usb: true,
            size_bytes: size,
            bus: "usb",
            class: "disk",
            external: Some(true),
            removable: Some(false),
            model: Some("Enclosure".into()),
            serial: Some(serial.into()),
            sector_size: Some(512),
            problem: None,
        }
    }

    #[test]
    fn reports_arrivals_departures_and_a_reused_name() {
        let mut watch = DiskWatch {
            known: vec![disk("/dev/a", "S1", 100)],
            usb_only: true,
        };
        assert!(watch.update(vec![disk("/dev/a", "S1", 100)]).is_empty());
        let plugged = watch.update(vec![disk("/dev/a", "S1", 100), disk("/dev/b", "S2", 200)]);
        assert_eq!(plugged, [DiskEvent::Arrived(disk("/dev/b", "S2", 200))]);
        let pulled = watch.update(vec![disk("/dev/b", "S2", 200)]);
        assert_eq!(pulled, [DiskEvent::Left(disk("/dev/a", "S1", 100))]);
        // The same name now belongs to another disk.
        let swapped = watch.update(vec![disk("/dev/b", "S3", 200)]);
        assert_eq!(
            swapped,
            [
                DiskEvent::Left(disk("/dev/b", "S2", 200)),
                DiskEvent::Arrived(disk("/dev/b", "S3", 200))
            ]
        );
        assert_eq!(watch.current(), [disk("/dev/b", "S3", 200)]);
    }
}
