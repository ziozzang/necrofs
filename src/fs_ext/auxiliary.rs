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

pub(super) fn blob(mut next: impl FnMut() -> Result<Vec<u8>>) -> Result<Option<Blob>> {
    let mut decoder = Decompress::new(true);
    let mut output = Vec::new();
    let mut scratch = [0; 8192];
    let mut input = Vec::new();
    let mut pos = 0;
    loop {
        if pos == input.len() {
            input = next()?;
            pos = 0;
        }
        let start = decoder.total_in();
        let end = decoder.total_out();
        let Ok(status) = decoder.decompress(&input[pos..], &mut scratch, FlushDecompress::None)
        else {
            return Ok(None);
        };
        let consumed = (decoder.total_in() - start) as usize;
        let produced = (decoder.total_out() - end) as usize;
        if decoder.total_in() > MAX_OBJECT as u64 || decoder.total_out() > MAX_OBJECT as u64 {
            return Ok(None);
        }
        output.extend_from_slice(&scratch[..produced]);
        if output.len() >= 5 && !output.starts_with(b"blob ") {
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
    let Some(split) = output.iter().take(32).position(|&b| b == 0) else {
        return Ok(None);
    };
    let len = output.len() - split - 1;
    if output[..split] != *format!("blob {len}").as_bytes() {
        return Ok(None);
    }
    let oid = format!("{:x}", Sha1::digest(&output));
    Ok(Some(Blob {
        payload: output.split_off(split + 1),
        compressed: decoder.total_in(),
        oid,
    }))
}
