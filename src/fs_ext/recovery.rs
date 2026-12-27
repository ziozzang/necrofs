//! Stream a validated logical map and compare current allocation with file evidence.
use super::{
    history::{Engine, Event},
    jbd2::Journal,
    superblock::Superblock,
    volume::{Volume, invalid},
};
use crate::{error::Result, forensics, safety::reader::BlockReader};
use serde::{Deserialize, Serialize};
use std::io::Write;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Candidate {
    #[serde(flatten)]
    pub event: Event,
    pub free_block_ratio: f64,
    pub damaged_ranges: Vec<[u64; 2]>,
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yara_matches: Vec<String>,
}
pub(crate) struct Recovery<'a>(pub(super) Volume<'a>);
impl<'a> Recovery<'a> {
    /// Check allocations and content against the replayed metadata used to identify candidates.
    pub(crate) fn new(
        reader: &'a mut BlockReader,
        fs: &'a Superblock,
        j: &Journal,
    ) -> Result<Self> {
        let mut vol = Volume::bootstrap(reader, fs)?;
        super::install_replay(&mut vol, j)?;
        Ok(Self(vol))
    }
    /// Read only the active replay metadata needed when dumping an existing catalog.
    pub(crate) fn for_dump(
        reader: &'a mut BlockReader,
        fs: &'a Superblock,
        progress: &crate::progress::Progress,
    ) -> Result<Self> {
        let mut vol = Volume::bootstrap(reader, fs)?;
        if fs.needs_recovery {
            let j = super::jbd2::scan(&mut vol, super::Effort::Full, progress)?;
            vol.install(j.overlay(true)?);
        }
        Ok(Self(vol))
    }
    /// Read source bytes as stored, without the journal overlay. Used to notice a changed source.
    pub(crate) fn raw_read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.0.raw_read(at, out)
    }
    /// Report whether any read so far hit an unreadable sector.
    pub(crate) fn has_read_errors(&self) -> bool {
        self.0.has_read_errors()
    }
    /// Stream holes and mapped data through EOF, recording half-open damaged byte intervals.
    pub(crate) fn stream(&mut self, mut event: Event, out: &mut impl Write) -> Result<Candidate> {
        let vol = &mut self.0;
        vol.clear_doubt();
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
        if let Some(oid) = &event.evidence.git_oid {
            let [run] = event.runs.as_slice() else {
                return Err(invalid("invalid loose object mapping"));
            };
            if event.evidence.engine != Engine::Auxiliary
                || run.unwritten
                || run.logical != 0
                || run.length > (super::auxiliary::MAX_OBJECT as u64).div_ceil(bs)
            {
                return Err(invalid("invalid loose object evidence"));
            }
            let mut blocks = run.physical..run.physical + run.length;
            let blob = super::auxiliary::blob(|| {
                let Some(n) = blocks.next() else {
                    return Ok(Vec::new());
                };
                if vol.block_allocated(n)? {
                    return Ok(Vec::new());
                }
                vol.block(n)
            })?
            .ok_or_else(|| invalid("invalid loose object"))?;
            if &blob.oid != oid
                || blob.payload.len() as u64 != event.size
                || blob.compressed.div_ceil(bs) != run.length
            {
                return Err(invalid("loose object changed"));
            }
            out.write_all(&blob.payload)?;
            event.status = "UNVERIFIED".into();
            let mut hasher = forensics::hashes::MultiHasher::new();
            hasher.update(&blob.payload);
            let digests = hasher.finalize();
            let mut candidate = Candidate {
                event,
                free_block_ratio: 1.0,
                damaged_ranges: Vec::new(),
                content_sha256: digests.sha256.clone(),
                content_sha1: None,
                content_md5: None,
                entropy: None,
                mime: None,
                yara_matches: Vec::new(),
            };
            forensics::enrich_candidate(&mut candidate, digests);
            return Ok(candidate);
        }
        let is_live = event.is_live();
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut content = (!is_live
            && event.evidence.engine == Engine::Journal
            && !event.name_evidence.is_empty())
        .then(|| super::content::ContentCheck::new(&event.name));
        let mut initialized = 0u64;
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
                if is_live {
                    if !r.unwritten {
                        let allocated = vol.block_allocated(block);
                        match allocated {
                            Ok(true) => {
                                data = Some(vol.block(block)?);
                                initialized += 1;
                            }
                            Ok(false) => {
                                free += 1;
                                mark_damage(&mut damage, offset, count);
                            }
                            Err(crate::error::Error::Invalid(_)) => {
                                mark_damage(&mut damage, offset, count);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                } else {
                    let allocated = match vol.block_allocated(block) {
                        Ok(value) => value,
                        // An unreadable allocation map cannot confirm historical bytes.
                        Err(crate::error::Error::Invalid(_))
                            if event.evidence.engine == Engine::Journal =>
                        {
                            true
                        }
                        Err(e) => return Err(e),
                    };
                    if !allocated {
                        free += 1;
                    }
                    if !r.unwritten && (!allocated || event.evidence.engine == Engine::Journal) {
                        data = Some(vol.block(block)?);
                        initialized += 1;
                    }
                    if allocated {
                        mark_damage(&mut damage, offset, count);
                    }
                }
            } else if !is_live && event.evidence.engine != Engine::Journal {
                mapped += 1;
                mark_damage(&mut damage, offset, count);
            }
            let chunk = &data.as_deref().unwrap_or(&zeros)[..count];
            if let Some(check) = &mut content {
                check.feed(chunk)
            }
            nonzero |= chunk.iter().any(|b| *b != 0);
            hash.update(chunk);
            out.write_all(chunk)?;
        }
        event.status = if is_live {
            if !damage.is_empty() || vol.has_read_errors() || vol.doubted() {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if vol.has_read_errors() || vol.doubted() {
            // Unreadable sectors, or allocation state taken from a damaged group descriptor.
            "UNVERIFIED"
        } else if !nonzero {
            "TRIMMED_SUSPECT"
        } else if event.has_verified_provenance()
            && initialized == event.size.div_ceil(bs)
            && content.is_some_and(|check| check.matches())
        {
            "VERIFIED"
        } else {
            "UNVERIFIED"
        }
        .into();
        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if mapped == 0 {
                0.0
            } else {
                free as f64 / mapped as f64
            },
            damaged_ranges: damage,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut candidate, digests);
        Ok(candidate)
    }
}

fn mark_damage(ranges: &mut Vec<[u64; 2]>, offset: u64, count: usize) {
    let end = offset + count as u64;
    if let Some(last) = ranges.last_mut().filter(|r| r[1] == offset) {
        last[1] = end;
    } else {
        ranges.push([offset, end]);
    }
}
