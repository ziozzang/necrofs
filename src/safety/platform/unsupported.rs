//! Reserved for native read-only block access on macOS and Windows.
use super::{Device, Path, ReadOnlyInput, Result, io};

pub(crate) fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "read-only device discovery and recovery on {} are not implemented",
            std::env::consts::OS
        ),
    )
}

pub(crate) fn devices(_usb_only: bool) -> Result<Vec<Device>> {
    Err(unsupported().into())
}

pub(crate) enum Input {}
impl ReadOnlyInput for Input {
    type Identity = ();

    fn open(_path: &Path, _expected: &Self::Identity) -> Result<(Self, u64)> {
        Err(unsupported().into())
    }
    fn read_exact_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<()> {
        match *self {}
    }
}

pub(crate) fn is_media_error(_: &io::Error) -> bool {
    false
}
