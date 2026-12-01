//! Stream a validated logical map and compare current allocation with file evidence.
use super::{
    history::Event,
    jbd2::Journal,
    superblock::Superblock,
    volume::{Volume, invalid},
};
use crate::{error::Result, safety::reader::BlockReader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;

#[derive(Serialize, Deserialize)]
pub(crate) struct Candidate {
    #[serde(flatten)]
    pub event: Event,
    pub engine: String,
    pub free_block_ratio: f64,
    pub damaged_ranges: Vec<[u64; 2]>,
    pub content_sha256: String,
}
fn signature(name: &str, first: &[u8], file_size: u64) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("py" | "r" | "sh" | "m" | "txt" | "csv") => {
            let text = match std::str::from_utf8(first) {
                Ok(s) => Some(s),
                Err(e) if (first.len() as u64) < file_size && e.error_len().is_none() => {
                    std::str::from_utf8(&first[..e.valid_up_to()]).ok()
                }
                _ => None,
            };
            text.is_some_and(|s| {
                !s.trim().is_empty()
                    && s.chars()
                        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            })
        }
        Some("npy") => first.starts_with(b"\x93NUMPY") && matches!(first.get(6), Some(1..=3)),
        Some("mat") => {
            (first.starts_with(b"MATLAB 5.0 MAT-file")
                && matches!(first.get(126..128), Some(b"IM" | b"MI")))
                || (first.starts_with(b"MATLAB 7.3 MAT-file")
                    && first.get(512..520) == Some(b"\x89HDF\r\n\x1a\n"))
        }
        Some("h5" | "hdf5") => [0, 512, 1024, 2048]
            .iter()
            .any(|&i| first.get(i..i + 8) == Some(b"\x89HDF\r\n\x1a\n")),
        _ => false,
    }
}
pub(crate) struct Recovery<'a>(Volume<'a>);
impl<'a> Recovery<'a> {
    /// Apply the active metadata overlay before checking any allocation or reading output bytes.
    pub(crate) fn new(
        reader: &'a mut BlockReader,
        fs: &'a Superblock,
        j: &Journal,
    ) -> Result<Self> {
        let mut vol = Volume::bootstrap(reader, fs)?;
        vol.install(j.overlay(fs.needs_recovery)?);
        Ok(Self(vol))
    }
    /// Read only the active replay metadata needed when dumping an existing catalog.
    pub(crate) fn for_dump(reader: &'a mut BlockReader, fs: &'a Superblock) -> Result<Self> {
        let mut vol = Volume::bootstrap(reader, fs)?;
        if fs.needs_recovery {
            let j = super::jbd2::scan(&mut vol)?;
            vol.install(j.overlay(true)?);
        }
        Ok(Self(vol))
    }
    /// Stream holes and mapped data through EOF, recording half-open damaged byte intervals.
    pub(crate) fn stream(&mut self, mut event: Event, out: &mut impl Write) -> Result<Candidate> {
        let vol = &mut self.0;
        let bs = u64::from(vol.fs.block_size);
        if event.size > bs * (1u64 << 32) {
            return Err(invalid("invalid catalog file size"));
        }
        let mut end = 0;
        for r in &event.runs {
            if r.length == 0
                || r.logical < end
                || r.physical == 0
                || r.physical
                    .checked_add(r.length)
                    .is_none_or(|n| n > vol.fs.block_count)
            {
                return Err(invalid("invalid candidate map"));
            }
            end = r
                .logical
                .checked_add(r.length)
                .filter(|n| *n <= 1u64 << 32)
                .ok_or_else(|| invalid("candidate map overflow"))?;
        }
        let mut hash = Sha256::new();
        let mut first = Vec::new();
        let mut nonzero = false;
        let mut free = 0u64;
        let mut mapped = 0u64;
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let zeros = vec![0; bs as usize];
        let mut runs = event.runs.iter().peekable();
        for logical in 0..event.size.div_ceil(bs) {
            while runs.peek().is_some_and(|r| r.logical + r.length <= logical) {
                runs.next();
            }
            let mut data = None;
            let offset = logical * bs;
            let count = (event.size - offset).min(bs) as usize;
            if let Some(r) = runs.peek().filter(|r| r.logical <= logical) {
                let block = r.physical + (logical - r.logical);
                mapped += 1;
                if vol.block_allocated(block)? {
                    let end = offset + count as u64;
                    if let Some(last) = damage.last_mut().filter(|p| p[1] == offset) {
                        last[1] = end
                    } else {
                        damage.push([offset, end]);
                    }
                } else {
                    free += 1
                }
                if !r.unwritten {
                    data = Some(vol.block(block)?);
                }
            }
            let chunk = &data.as_deref().unwrap_or(&zeros)[..count];
            if logical == 0 {
                first.extend_from_slice(chunk)
            }
            nonzero |= chunk.iter().any(|b| *b != 0);
            hash.update(chunk);
            out.write_all(chunk)?;
        }
        event.status = if !damage.is_empty() {
            "PARTIAL"
        } else if vol.has_read_errors() {
            "UNVERIFIED"
        } else if !nonzero {
            "TRIMMED_SUSPECT"
        } else if event.trusted && mapped > 0 && signature(&event.name, &first, event.size) {
            "VERIFIED"
        } else {
            "UNVERIFIED"
        }
        .into();
        Ok(Candidate {
            event,
            engine: "journal".into(),
            free_block_ratio: if mapped == 0 {
                0.0
            } else {
                free as f64 / mapped as f64
            },
            damaged_ranges: damage,
            content_sha256: format!("{:x}", hash.finalize()),
        })
    }
}
