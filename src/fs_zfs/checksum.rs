//! Pure-Rust ZFS checksums: Fletcher-4 and SHA-256 for block pointers and self-checksummed
//! vdev labels / uberblocks (`zio_eck_t`).

use super::layout::{
    ZIO_CHECKSUM_FLETCHER_4, ZIO_CHECKSUM_OFF, ZIO_CHECKSUM_SHA256, ZIO_ECK_MAGIC,
};
use sha2::{Digest, Sha256};

/// Compute OpenZFS Fletcher-4 over 32-bit words of `data`.
pub(crate) fn fletcher4(data: &[u8], little_endian: bool) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for chunk in data.as_chunks::<4>().0 {
        let word = if little_endian {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        a = a.wrapping_add(u64::from(word));
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

/// Compute OpenZFS SHA-256 checksum formatted as four `u64` words (big-endian per word).
pub(crate) fn sha256_zfs(data: &[u8]) -> [u64; 4] {
    let digest = Sha256::digest(data);
    let mut out = [0u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i * 8;
        *slot = u64::from_be_bytes([
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
            digest[start + 4],
            digest[start + 5],
            digest[start + 6],
            digest[start + 7],
        ]);
    }
    out
}

/// Verification result for a block pointer or self-checksummed metadata trailer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChecksumStatus {
    Ok,
    Mismatch,
    Disabled,
    Unsupported(u8),
}

/// Verify a `blkptr_t` checksum against the raw on-disk (potentially compressed) bytes.
pub(crate) fn verify_bp(
    algo: u8,
    expected: [u64; 4],
    raw: &[u8],
    little_endian: bool,
) -> ChecksumStatus {
    match algo {
        ZIO_CHECKSUM_OFF => ChecksumStatus::Disabled,
        ZIO_CHECKSUM_FLETCHER_4 => {
            if !raw.len().is_multiple_of(4) {
                return ChecksumStatus::Mismatch;
            }
            if fletcher4(raw, little_endian) == expected {
                ChecksumStatus::Ok
            } else {
                ChecksumStatus::Mismatch
            }
        }
        ZIO_CHECKSUM_SHA256 => {
            if sha256_zfs(raw) == expected {
                ChecksumStatus::Ok
            } else {
                ChecksumStatus::Mismatch
            }
        }
        other => ChecksumStatus::Unsupported(other),
    }
}

/// Verify a self-checksummed OpenZFS `zio_eck_t` trailer (used by vdev labels and uberblocks).
///
/// OpenZFS computes SHA-256 over the full region with `zec_cksum` (last 32 bytes) temporarily
/// replaced by `[vdev_offset, 0, 0, 0]` in the block's endianness.
pub(crate) fn verify_eck(buf: &[u8], vdev_offset: u64, little_endian: bool) -> ChecksumStatus {
    if buf.len() < 40 {
        return ChecksumStatus::Mismatch;
    }
    let eck_off = buf.len() - 40;
    let read_u64 = |at: usize| -> u64 {
        let slice = [
            buf[at],
            buf[at + 1],
            buf[at + 2],
            buf[at + 3],
            buf[at + 4],
            buf[at + 5],
            buf[at + 6],
            buf[at + 7],
        ];
        if little_endian {
            u64::from_le_bytes(slice)
        } else {
            u64::from_be_bytes(slice)
        }
    };
    let magic = read_u64(eck_off);
    if magic != ZIO_ECK_MAGIC {
        return ChecksumStatus::Mismatch;
    }
    let expected = [
        read_u64(eck_off + 8),
        read_u64(eck_off + 16),
        read_u64(eck_off + 24),
        read_u64(eck_off + 32),
    ];
    let mut copy = buf.to_vec();
    let offset_bytes = if little_endian {
        vdev_offset.to_le_bytes()
    } else {
        vdev_offset.to_be_bytes()
    };
    copy[eck_off + 8..eck_off + 16].copy_from_slice(&offset_bytes);
    copy[eck_off + 16..eck_off + 40].fill(0);
    if sha256_zfs(&copy) == expected {
        ChecksumStatus::Ok
    } else {
        ChecksumStatus::Mismatch
    }
}

/// Write an OpenZFS `zio_eck_t` trailer checksum at the end of `buf` (for unit tests).
#[cfg(test)]
pub(crate) fn stamp_eck(buf: &mut [u8], vdev_offset: u64, little_endian: bool) {
    let eck_off = buf.len() - 40;
    let put = |b: &mut [u8], at: usize, v: u64| {
        let bytes = if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        b[at..at + 8].copy_from_slice(&bytes);
    };
    put(buf, eck_off, ZIO_ECK_MAGIC);
    put(buf, eck_off + 8, vdev_offset);
    put(buf, eck_off + 16, 0);
    put(buf, eck_off + 24, 0);
    put(buf, eck_off + 32, 0);
    let cksum = sha256_zfs(buf);
    for (i, w) in cksum.iter().enumerate() {
        put(buf, eck_off + 8 + i * 8, *w);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher4_and_eck_round_trip() {
        let data = b"OpenZFS test block payload!!1234";
        let c = fletcher4(data, true);
        assert_eq!(
            verify_bp(ZIO_CHECKSUM_FLETCHER_4, c, data, true),
            ChecksumStatus::Ok
        );
        let mut bad = data.to_vec();
        bad[0] ^= 1;
        assert_eq!(
            verify_bp(ZIO_CHECKSUM_FLETCHER_4, c, &bad, true),
            ChecksumStatus::Mismatch
        );

        let sc = sha256_zfs(data);
        assert_eq!(
            verify_bp(ZIO_CHECKSUM_SHA256, sc, data, true),
            ChecksumStatus::Ok
        );
        assert_eq!(
            verify_bp(ZIO_CHECKSUM_SHA256, sc, &bad, true),
            ChecksumStatus::Mismatch
        );

        let mut ub = vec![0u8; 1024];
        ub[..8].copy_from_slice(&super::super::layout::UBERBLOCK_MAGIC.to_le_bytes());
        stamp_eck(&mut ub, 0x20000, true);
        assert_eq!(verify_eck(&ub, 0x20000, true), ChecksumStatus::Ok);
        assert_eq!(verify_eck(&ub, 0x20400, true), ChecksumStatus::Mismatch);
    }
}
