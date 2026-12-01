//! Bounded decoding of a block-aligned loose Git blob.
use crate::error::Result;
use flate2::{Decompress, FlushDecompress, Status};
use sha1::{Digest, Sha1};

pub(super) const MAX_OBJECT: usize = 16 << 20;
pub(super) struct Blob {
    pub payload: Vec<u8>,
    pub compressed: u64,
    pub oid: String,
}

pub(super) fn blob(next: impl FnMut() -> Result<Vec<u8>>) -> Result<Option<Blob>> {
    let mut remaining = MAX_OBJECT as u64;
    probe_blob(&mut remaining, next)
}

// Charge malformed streams too, since their decoded bytes cost the same work.
pub(super) fn probe_blob(
    remaining: &mut u64,
    mut next: impl FnMut() -> Result<Vec<u8>>,
) -> Result<Option<Blob>> {
    if *remaining == 0 {
        return Ok(None);
    }
    let mut decoder = Decompress::new(true);
    let mut output = Vec::new();
    let mut scratch = [0; 8192];
    let mut input = Vec::new();
    let mut pos = 0;
    let mut expected = None;
    loop {
        if pos == input.len() {
            input = next()?;
            pos = 0;
        }
        let start = decoder.total_in();
        let end = decoder.total_out();
        // Request only the header first, then at most one byte past the declared EOF.
        let allowance = expected.map_or(32, |(_, total)| total + 1) - output.len();
        let chunk = allowance.min(scratch.len());
        let Ok(status) =
            decoder.decompress(&input[pos..], &mut scratch[..chunk], FlushDecompress::None)
        else {
            return Ok(None);
        };
        let consumed = (decoder.total_in() - start) as usize;
        let produced = (decoder.total_out() - end) as usize;
        if decoder.total_in() > MAX_OBJECT as u64 || decoder.total_out() > MAX_OBJECT as u64 {
            return Ok(None);
        }
        if produced as u64 > *remaining {
            *remaining = 0;
            return Ok(None);
        }
        *remaining -= produced as u64;
        output.extend_from_slice(&scratch[..produced]);
        if output.len() >= 5 && !output.starts_with(b"blob ") {
            return Ok(None);
        }
        if expected.is_none() {
            if let Some(split) = output.iter().position(|&b| b == 0) {
                let length = output.get(5..split).and_then(|digits| {
                    let text = std::str::from_utf8(digits).ok()?;
                    let n = text.parse::<usize>().ok()?;
                    (n <= MAX_OBJECT && n.to_string() == text).then_some(n)
                });
                let Some(total) = length.map(|n| n + split + 1).filter(|n| *n <= MAX_OBJECT) else {
                    return Ok(None);
                };
                expected = Some((split + 1, total));
            } else if output.len() == 32 {
                return Ok(None);
            }
        }
        if expected.is_some_and(|(_, total)| output.len() > total) {
            return Ok(None);
        }
        pos += consumed;
        if status == Status::StreamEnd {
            break;
        }
        if consumed == 0 && produced == 0 {
            return Ok(None);
        }
    }
    let Some((header, _)) = expected.filter(|(_, total)| *total == output.len()) else {
        return Ok(None);
    };
    let oid = format!("{:x}", Sha1::digest(&output));
    Ok(Some(Blob {
        payload: output.split_off(header),
        compressed: decoder.total_in(),
        oid,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    #[test]
    fn invalid_header_or_extra_payload_stops_before_reading_the_tail() {
        for header in [
            b"blob 999999999999999999999999999999".as_slice(),
            b"blob 1\0xx",
            b"blob 01\0",
            b"blob 16777217\0",
        ] {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
            encoder.write_all(header).unwrap();
            encoder.write_all(&[b'x'; 8192]).unwrap();
            let compressed = encoder.finish().unwrap();
            let mut reads = 0;
            assert!(
                blob(|| {
                    reads += 1;
                    assert_eq!(reads, 1);
                    Ok(compressed[..128].to_vec())
                })
                .unwrap()
                .is_none()
            );
        }
    }
}
