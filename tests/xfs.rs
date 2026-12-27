//! End-to-end integration tests for read-only Linux XFS (v4 and v5 CRC32C) support:
//! - `devices --source` detection (whole-disk & GPT partition, label, `readable: true`)
//! - `inspect --live-tree` (nested dirs, shortform / single-block / leaf / node dirs,
//!   inline & BMAP/BMA3 B+tree extents, multi-extent files, hard links, symlinks, xattrs,
//!   MACB timestamps incl. v3 `crtime`, SHA-256)
//! - `scan --full`, `scan --quick`, `scan --only` (targeted fast scan), `filter`
//! - Circular journal log (`0xFEEDBABA`, `h_cycle_data`, v5 LE `h_crc`, `XFS_LI_INODE`,
//!   `XFS_LI_BUF`) recovery: `VERIFIED`, `PARTIAL`, `TRIMMED_SUSPECT`
//! - Unlinked-inode scan (`Engine::Orphan`, `di_nlink == 0` and `di_mode == 0`)
//! - `journal`, `timeline` (json / csv / bodyfile / text), `plan`
//! - `dump` (full & `--only`) with SHA-256 byte-for-byte verification
//! - `check` read-only pass (v4 & v5), corrupt CRC32C detection on SB/AGF/AGI/inode/backup SB,
//!   and honest `--repair` refusal with `XFS_REPAIR_UNSUPPORTED`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn necrofs() -> Command {
    Command::new(env!("CARGO_BIN_EXE_necrofs"))
}

fn run_json(args: &[&str]) -> (Output, Value) {
    let out = necrofs().args(args).output().expect("spawn necrofs");
    let text = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}) stdout={text:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out, val)
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// XFS v5 CRC32C (`__le32` on disk per `xfs_end_cksum`) using the `crc32c` crate already in deps.
fn stamp_crc_be(buf: &mut [u8], csum_off: usize) {
    buf[csum_off..csum_off + 4].fill(0);
    let crc = crc32c::crc32c(buf);
    buf[csum_off..csum_off + 4].copy_from_slice(&crc.to_le_bytes());
}

/// XFS log record header CRC32C (little-endian slot at 0x20).
fn stamp_crc_le(buf: &mut [u8], csum_off: usize) {
    buf[csum_off..csum_off + 4].fill(0);
    let crc = crc32c::crc32c(buf);
    buf[csum_off..csum_off + 4].copy_from_slice(&crc.to_le_bytes());
}

fn pack_bmbt_rec(unwritten: bool, startoff: u64, startblock: u64, blockcount: u64) -> [u8; 16] {
    let hi = (u64::from(unwritten) << 63)
        | ((startoff & ((1u64 << 54) - 1)) << 9)
        | ((startblock >> 43) & 0x1FF);
    let lo = (startblock << 21) | (blockcount & ((1u64 << 21) - 1));
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&hi.to_be_bytes());
    out[8..].copy_from_slice(&lo.to_be_bytes());
    out
}

/// Minimal synthetic XFS v4 / v5 image builder (strictly from public XFS spec).
struct XfsBuilder {
    v5: bool,
    blocksize: u32,
    sectsize: u16,
    inodesize: u16,
    agblocks: u32,
    agcount: u32,
    agblklog: u8,
    inopblock: u16,
    inopblog: u8,
    logstart_lin: u64,
    logblocks: u32,
    uuid: [u8; 16],
    label: String,
    data: Vec<u8>,
}

impl XfsBuilder {
    fn new(v5: bool, agcount: u32, agblocks: u32, label: &str) -> Self {
        let blocksize = 4096u32;
        let sectsize = 512u16;
        let inodesize = 512u16;
        let inopblock = (blocksize / u32::from(inodesize)) as u16;
        let inopblog = inopblock.trailing_zeros() as u8;
        let agblklog = (32u32 - (agblocks - 1).leading_zeros()).max(1) as u8;
        let dblocks = u64::from(agcount) * u64::from(agblocks);
        let total_bytes = (dblocks * u64::from(blocksize)) as usize;
        let uuid = [
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
            0x66,
            0x47,
            0x88,
            0x99,
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            0xEE,
            0x00,
            if v5 { 0x05 } else { 0x04 },
        ];
        Self {
            v5,
            blocksize,
            sectsize,
            inodesize,
            agblocks,
            agcount,
            agblklog,
            inopblock,
            inopblog,
            logstart_lin: 40,
            logblocks: 16,
            uuid,
            label: label.to_owned(),
            data: vec![0u8; total_bytes],
        }
    }

    fn fsblock(&self, agno: u32, agbno: u32) -> u64 {
        (u64::from(agno) << u32::from(self.agblklog)) | u64::from(agbno)
    }

    fn make_ino(&self, agno: u32, agino: u32) -> u64 {
        let shift = u32::from(self.inopblog) + u32::from(self.agblklog);
        (u64::from(agno) << shift) | u64::from(agino)
    }

    fn lin_off(&self, lin_block: u64) -> usize {
        (lin_block * u64::from(self.blocksize)) as usize
    }

    fn ag_off(&self, agno: u32) -> usize {
        self.lin_off(u64::from(agno) * u64::from(self.agblocks))
    }

    fn write_block(&mut self, agno: u32, agbno: u32, bytes: &[u8]) {
        let off = self.ag_off(agno) + (agbno as usize) * (self.blocksize as usize);
        let len = bytes.len().min(self.blocksize as usize);
        self.data[off..off + len].copy_from_slice(&bytes[..len]);
    }

    fn write_superblock(&mut self, agno: u32, rootino: u64) {
        let sec = usize::from(self.sectsize);
        let mut sb = vec![0u8; sec];
        let dblocks = u64::from(self.agcount) * u64::from(self.agblocks);
        let logstart = self.fsblock(0, self.logstart_lin as u32);
        let versionnum: u16 = if self.v5 {
            0x0005 | 0x1000 | 0x0020 | 0x0010 | 0x2000 | 0x8000
        } else {
            0x0004 | 0x1000 | 0x0020 | 0x0010 | 0x8000
        };
        sb[0x00..0x04].copy_from_slice(b"XFSB");
        sb[0x04..0x08].copy_from_slice(&self.blocksize.to_be_bytes());
        sb[0x08..0x10].copy_from_slice(&dblocks.to_be_bytes());
        sb[0x20..0x30].copy_from_slice(&self.uuid);
        sb[0x30..0x38].copy_from_slice(&logstart.to_be_bytes());
        sb[0x38..0x40].copy_from_slice(&rootino.to_be_bytes());
        sb[0x54..0x58].copy_from_slice(&self.agblocks.to_be_bytes());
        sb[0x58..0x5C].copy_from_slice(&self.agcount.to_be_bytes());
        sb[0x60..0x64].copy_from_slice(&self.logblocks.to_be_bytes());
        sb[0x64..0x66].copy_from_slice(&versionnum.to_be_bytes());
        sb[0x66..0x68].copy_from_slice(&self.sectsize.to_be_bytes());
        sb[0x68..0x6A].copy_from_slice(&self.inodesize.to_be_bytes());
        sb[0x6A..0x6C].copy_from_slice(&self.inopblock.to_be_bytes());
        let lbl = self.label.as_bytes();
        let copy_len = lbl.len().min(12);
        sb[0x6C..0x6C + copy_len].copy_from_slice(&lbl[..copy_len]);
        sb[0x78] = self.blocksize.trailing_zeros() as u8;
        sb[0x79] = self.sectsize.trailing_zeros() as u8;
        sb[0x7A] = self.inodesize.trailing_zeros() as u8;
        sb[0x7B] = self.inopblog;
        sb[0x7C] = self.agblklog;
        sb[0xC0] = 0; // dirblklog = 0 -> dir block size = 4096
        sb[0xC1] = self.sectsize.trailing_zeros() as u8;
        sb[0xC2..0xC4].copy_from_slice(&self.sectsize.to_be_bytes());
        // Enable ftype on v4 (features2) and v5 (incompat).
        sb[0xC8..0xCC].copy_from_slice(&0x0200u32.to_be_bytes());
        if self.v5 {
            sb[0xD8..0xDC].copy_from_slice(&0x01u32.to_be_bytes()); // FTYPE
            stamp_crc_be(&mut sb, 0xE0);
        }
        let off = self.ag_off(agno);
        self.data[off..off + sec].copy_from_slice(&sb);
    }

    fn write_agf(&mut self, agno: u32, bno_root: u32, cnt_root: u32, freeblks: u32) {
        let sec = usize::from(self.sectsize);
        let mut agf = vec![0u8; sec];
        agf[0x00..0x04].copy_from_slice(b"XAGF");
        agf[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agf[0x08..0x0C].copy_from_slice(&agno.to_be_bytes());
        agf[0x0C..0x10].copy_from_slice(&self.agblocks.to_be_bytes());
        agf[0x10..0x14].copy_from_slice(&bno_root.to_be_bytes());
        agf[0x14..0x18].copy_from_slice(&cnt_root.to_be_bytes());
        agf[0x18..0x1C].copy_from_slice(&u32::MAX.to_be_bytes());
        agf[0x1C..0x20].copy_from_slice(&1u32.to_be_bytes());
        agf[0x20..0x24].copy_from_slice(&1u32.to_be_bytes());
        agf[0x34..0x38].copy_from_slice(&freeblks.to_be_bytes());
        agf[0x38..0x3C].copy_from_slice(&freeblks.to_be_bytes());
        if self.v5 {
            agf[0x40..0x50].copy_from_slice(&self.uuid);
            stamp_crc_be(&mut agf, 0xD8);
        }
        let off = self.ag_off(agno) + sec;
        self.data[off..off + sec].copy_from_slice(&agf);
    }

    fn write_agi(
        &mut self,
        agno: u32,
        inobt_root: u32,
        count: u32,
        freecount: u32,
        unlinked_bucket0: u32,
    ) {
        let sec = usize::from(self.sectsize);
        let mut agi = vec![0u8; sec];
        agi[0x00..0x04].copy_from_slice(b"XAGI");
        agi[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agi[0x08..0x0C].copy_from_slice(&agno.to_be_bytes());
        agi[0x0C..0x10].copy_from_slice(&self.agblocks.to_be_bytes());
        agi[0x10..0x14].copy_from_slice(&count.to_be_bytes());
        agi[0x14..0x18].copy_from_slice(&inobt_root.to_be_bytes());
        agi[0x18..0x1C].copy_from_slice(&1u32.to_be_bytes());
        agi[0x1C..0x20].copy_from_slice(&freecount.to_be_bytes());
        agi[0x20..0x24].copy_from_slice(&u32::MAX.to_be_bytes());
        agi[0x24..0x28].copy_from_slice(&u32::MAX.to_be_bytes());
        for i in 0..64 {
            let val = if i == 0 { unlinked_bucket0 } else { u32::MAX };
            agi[0x28 + i * 4..0x28 + i * 4 + 4].copy_from_slice(&val.to_be_bytes());
        }
        if self.v5 {
            agi[0x128..0x138].copy_from_slice(&self.uuid);
            agi[0x148..0x14C].copy_from_slice(&u32::MAX.to_be_bytes()); // free_root unused
            stamp_crc_be(&mut agi, 0x138);
        }
        let off = self.ag_off(agno) + sec * 2;
        self.data[off..off + sec].copy_from_slice(&agi);
    }

    fn write_alloc_leaf(&mut self, agno: u32, agbno: u32, by_count: bool, recs: &[(u32, u32)]) {
        let mut blk = vec![0u8; self.blocksize as usize];
        let magic = match (self.v5, by_count) {
            (true, false) => b"AB3B",
            (false, false) => b"ABTB",
            (true, true) => b"AB3C",
            (false, true) => b"ABTC",
        };
        blk[0..4].copy_from_slice(magic);
        blk[4..6].copy_from_slice(&0u16.to_be_bytes()); // level 0
        blk[6..8].copy_from_slice(&(recs.len() as u16).to_be_bytes());
        blk[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        blk[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let hdr = if self.v5 {
            let daddr = ((u64::from(agno) * u64::from(self.agblocks) + u64::from(agbno))
                * u64::from(self.blocksize))
                / 512;
            blk[0x10..0x18].copy_from_slice(&daddr.to_be_bytes());
            blk[0x20..0x30].copy_from_slice(&self.uuid);
            blk[0x30..0x34].copy_from_slice(&agno.to_be_bytes());
            56
        } else {
            16
        };
        for (i, &(start, len)) in recs.iter().enumerate() {
            let off = hdr + i * 8;
            blk[off..off + 4].copy_from_slice(&start.to_be_bytes());
            blk[off + 4..off + 8].copy_from_slice(&len.to_be_bytes());
        }
        if self.v5 {
            stamp_crc_be(&mut blk, 0x34);
        }
        self.write_block(agno, agbno, &blk);
    }

    fn write_inobt_leaf(&mut self, agno: u32, agbno: u32, startino: u32, free_mask: u64) {
        let mut blk = vec![0u8; self.blocksize as usize];
        let magic = if self.v5 { b"IAB3" } else { b"IABT" };
        blk[0..4].copy_from_slice(magic);
        blk[4..6].copy_from_slice(&0u16.to_be_bytes()); // level 0
        blk[6..8].copy_from_slice(&1u16.to_be_bytes()); // 1 chunk record
        blk[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        blk[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let hdr = if self.v5 {
            let daddr = ((u64::from(agno) * u64::from(self.agblocks) + u64::from(agbno))
                * u64::from(self.blocksize))
                / 512;
            blk[0x10..0x18].copy_from_slice(&daddr.to_be_bytes());
            blk[0x20..0x30].copy_from_slice(&self.uuid);
            blk[0x30..0x34].copy_from_slice(&agno.to_be_bytes());
            56
        } else {
            16
        };
        blk[hdr..hdr + 4].copy_from_slice(&startino.to_be_bytes());
        blk[hdr + 4..hdr + 8].copy_from_slice(&free_mask.count_ones().to_be_bytes());
        blk[hdr + 8..hdr + 16].copy_from_slice(&free_mask.to_be_bytes());
        if self.v5 {
            stamp_crc_be(&mut blk, 0x34);
        }
        self.write_block(agno, agbno, &blk);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_inode(
        &self,
        ino: u64,
        mode: u16,
        format: u8,
        nlink: u32,
        size: u64,
        nextents: u32,
        times: (i32, i32, i32, i32), // atime, mtime, ctime, crtime
        data_fork: &[u8],
        attr_fork: Option<(u8, &[u8])>, // (aformat, bytes)
        next_unlinked: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; usize::from(self.inodesize)];
        let ver = if self.v5 { 3u8 } else { 2u8 };
        let core = if self.v5 { 176usize } else { 100usize };
        buf[0x00..0x02].copy_from_slice(b"IN");
        buf[0x02..0x04].copy_from_slice(&mode.to_be_bytes());
        buf[0x04] = ver;
        buf[0x05] = format;
        buf[0x08..0x0C].copy_from_slice(&1000u32.to_be_bytes()); // uid
        buf[0x0C..0x10].copy_from_slice(&1000u32.to_be_bytes()); // gid
        buf[0x10..0x14].copy_from_slice(&nlink.to_be_bytes());
        buf[0x20..0x24].copy_from_slice(&times.0.to_be_bytes());
        buf[0x28..0x2C].copy_from_slice(&times.1.to_be_bytes());
        buf[0x30..0x34].copy_from_slice(&times.2.to_be_bytes());
        buf[0x38..0x40].copy_from_slice(&size.to_be_bytes());
        buf[0x40..0x48].copy_from_slice(&size.div_ceil(u64::from(self.blocksize)).to_be_bytes());
        buf[0x4C..0x50].copy_from_slice(&nextents.to_be_bytes());
        buf[0x5C..0x60].copy_from_slice(&7u32.to_be_bytes()); // gen
        buf[0x60..0x64].copy_from_slice(&next_unlinked.to_be_bytes());

        if let Some((aformat, af)) = attr_fork {
            let forkoff_bytes = data_fork.len().next_multiple_of(8);
            buf[0x52] = (forkoff_bytes / 8) as u8;
            buf[0x53] = aformat;
            buf[0x50..0x52].copy_from_slice(&1u16.to_be_bytes());
            buf[core..core + data_fork.len()].copy_from_slice(data_fork);
            buf[core + forkoff_bytes..core + forkoff_bytes + af.len()].copy_from_slice(af);
        } else {
            buf[core..core + data_fork.len()].copy_from_slice(data_fork);
        }

        if self.v5 {
            buf[0x90..0x94].copy_from_slice(&times.3.to_be_bytes()); // crtime
            buf[0x98..0xA0].copy_from_slice(&ino.to_be_bytes()); // di_ino
            buf[0xA0..0xB0].copy_from_slice(&self.uuid);
            stamp_crc_be(&mut buf, 0x64);
        }
        buf
    }

    fn write_inode(&mut self, agno: u32, agino: u32, bytes: &[u8]) {
        let agbno = agino >> u32::from(self.inopblog);
        let slot = agino & ((1u32 << u32::from(self.inopblog)) - 1);
        let off = self.ag_off(agno)
            + (agbno as usize) * (self.blocksize as usize)
            + (slot as usize) * usize::from(self.inodesize);
        self.data[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn build_shortform_dir(&self, parent: u64, entries: &[(u64, &str, u8)]) -> Vec<u8> {
        let mut sf = Vec::new();
        sf.push(entries.len() as u8);
        sf.push(0); // 32-bit inodes
        sf.extend_from_slice(&(parent as u32).to_be_bytes());
        for &(ino, name, ftype) in entries {
            let nb = name.as_bytes();
            sf.push(nb.len() as u8);
            sf.extend_from_slice(&0u16.to_be_bytes());
            sf.extend_from_slice(nb);
            sf.push(ftype);
            sf.extend_from_slice(&(ino as u32).to_be_bytes());
        }
        sf
    }

    fn build_dir_block(
        &self,
        owner_ino: u64,
        single_block: bool,
        entries: &[(u64, &str, u8)],
    ) -> Vec<u8> {
        let bs = self.blocksize as usize;
        let mut blk = vec![0u8; bs];
        let hdr = if self.v5 {
            let magic = if single_block { b"XDB3" } else { b"XDD3" };
            blk[0..4].copy_from_slice(magic);
            blk[0x18..0x28].copy_from_slice(&self.uuid);
            blk[0x28..0x30].copy_from_slice(&owner_ino.to_be_bytes());
            64
        } else {
            let magic = if single_block { b"XD2B" } else { b"XD2D" };
            blk[0..4].copy_from_slice(magic);
            16
        };
        let mut pos = hdr;
        for &(ino, name, ftype) in entries {
            let nb = name.as_bytes();
            let raw_len = 9 + nb.len() + 1 + 2;
            let aligned = raw_len.next_multiple_of(8);
            blk[pos..pos + 8].copy_from_slice(&ino.to_be_bytes());
            blk[pos + 8] = nb.len() as u8;
            blk[pos + 9..pos + 9 + nb.len()].copy_from_slice(nb);
            blk[pos + 9 + nb.len()] = ftype;
            blk[pos + aligned - 2..pos + aligned].copy_from_slice(&(pos as u16).to_be_bytes());
            pos += aligned;
        }
        let tail = if single_block {
            let count = entries.len();
            let tstart = bs - 8;
            blk[tstart..tstart + 4].copy_from_slice(&(count as u32).to_be_bytes());
            blk[tstart + 4..tstart + 8].copy_from_slice(&0u32.to_be_bytes());
            tstart - count * 8
        } else {
            bs
        };
        if pos < tail {
            let free_len = tail - pos;
            blk[pos..pos + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
            blk[pos + 2..pos + 4].copy_from_slice(&(free_len as u16).to_be_bytes());
        }
        if self.v5 {
            stamp_crc_be(&mut blk, 0x04);
        }
        blk
    }

    fn build_dir_leaf(&self, owner_ino: u64, count: u16) -> Vec<u8> {
        let mut blk = vec![0u8; self.blocksize as usize];
        if self.v5 {
            blk[0..4].copy_from_slice(b"XDL3");
            blk[0x18..0x28].copy_from_slice(&self.uuid);
            blk[0x28..0x30].copy_from_slice(&owner_ino.to_be_bytes());
            blk[0x30..0x32].copy_from_slice(&count.to_be_bytes());
            stamp_crc_be(&mut blk, 0x0C);
        } else {
            blk[0..4].copy_from_slice(b"XD2L");
            blk[0x08..0x0A].copy_from_slice(&count.to_be_bytes());
        }
        blk
    }

    fn build_bmap_leaf(&self, owner_ino: u64, exts: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut blk = vec![0u8; self.blocksize as usize];
        let magic = if self.v5 { b"BMA3" } else { b"BMAP" };
        blk[0..4].copy_from_slice(magic);
        blk[4..6].copy_from_slice(&0u16.to_be_bytes()); // level 0
        blk[6..8].copy_from_slice(&(exts.len() as u16).to_be_bytes());
        blk[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        blk[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        let hdr = if self.v5 {
            blk[0x28..0x38].copy_from_slice(&self.uuid);
            blk[0x38..0x40].copy_from_slice(&owner_ino.to_be_bytes());
            72
        } else {
            24
        };
        for (i, &(so, sb, cnt)) in exts.iter().enumerate() {
            let rec = pack_bmbt_rec(false, so, sb, cnt);
            blk[hdr + i * 16..hdr + (i + 1) * 16].copy_from_slice(&rec);
        }
        if self.v5 {
            stamp_crc_be(&mut blk, 0x40);
        }
        blk
    }

    fn build_bmap_root(&self, data_fork_len: usize, first_off: u64, child_fsbno: u64) -> Vec<u8> {
        let mut fork = vec![0u8; data_fork_len];
        fork[0..2].copy_from_slice(&1u16.to_be_bytes()); // level 1
        fork[2..4].copy_from_slice(&1u16.to_be_bytes()); // 1 child
        let max_recs = (data_fork_len - 4) / 16;
        fork[4..12].copy_from_slice(&first_off.to_be_bytes());
        let ptr_off = 4 + max_recs * 8;
        fork[ptr_off..ptr_off + 8].copy_from_slice(&child_fsbno.to_be_bytes());
        fork
    }

    fn build_shortform_xattr(&self, name: &str, value: &[u8]) -> Vec<u8> {
        let nb = name.as_bytes();
        let totsize = 4 + 3 + nb.len() + value.len();
        let mut out = vec![0u8; totsize];
        out[0..2].copy_from_slice(&(totsize as u16).to_be_bytes());
        out[2] = 1; // count
        out[4] = nb.len() as u8;
        out[5] = value.len() as u8;
        out[6] = 0; // user namespace
        out[7..7 + nb.len()].copy_from_slice(nb);
        out[7 + nb.len()..].copy_from_slice(value);
        out
    }

    /// Write one XFS circular log record (`0xFEEDBABA`) containing log op items.
    fn write_log_record(&mut self, rel_off: usize, cycle: u32, lsn: u64, ops: &[(u32, u8, &[u8])]) {
        let mut payload = Vec::new();
        for &(tid, flags, body) in ops {
            payload.extend_from_slice(&tid.to_be_bytes());
            payload.extend_from_slice(&(body.len() as u32).to_be_bytes());
            payload.push(0x69); // XFS_TRANSACTION
            payload.push(flags);
            payload.extend_from_slice(&0u16.to_be_bytes());
            payload.extend_from_slice(body);
        }
        // Pad payload to 512-byte sector boundary.
        let padded_len = payload.len().next_multiple_of(512);
        payload.resize(padded_len, 0);

        let mut rec = vec![0u8; 512 + padded_len];
        rec[0x00..0x04].copy_from_slice(&0xFEED_BABAu32.to_be_bytes());
        rec[0x04..0x08].copy_from_slice(&cycle.to_be_bytes());
        rec[0x08..0x0C].copy_from_slice(&1u32.to_be_bytes()); // version 1
        rec[0x0C..0x10].copy_from_slice(&(padded_len as u32).to_be_bytes());
        rec[0x10..0x18].copy_from_slice(&lsn.to_be_bytes());
        rec[0x18..0x20].copy_from_slice(&lsn.to_be_bytes());
        rec[0x28..0x2C].copy_from_slice(&(ops.len() as u32).to_be_bytes());
        rec[0xAC..0xB0].copy_from_slice(&2u32.to_be_bytes()); // XLOG_FMT_LINUX_LE
        rec[0xB0..0xC0].copy_from_slice(&self.uuid);

        // Apply torn-write cycle stamp on the first sector if we want to exercise restoration.
        let sectors = padded_len / 512;
        for i in 0..sectors.min(32) {
            let soff = i * 512;
            let orig = &payload[soff..soff + 4];
            rec[0x2C + i * 4..0x2C + i * 4 + 4].copy_from_slice(orig);
            payload[soff..soff + 4].copy_from_slice(&cycle.to_be_bytes());
        }
        rec[512..].copy_from_slice(&payload);
        if self.v5 {
            stamp_crc_le(&mut rec, 0x20);
        }
        let log_base = self.lin_off(self.logstart_lin) + rel_off;
        self.data[log_base..log_base + rec.len()].copy_from_slice(&rec);
    }

    fn build_inode_log_op(&self, ino: u64, inode_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // xfs_inode_log_format_t (LE, 56 bytes)
        let mut ilf = vec![0u8; 56];
        ilf[0..2].copy_from_slice(&0x123Bu16.to_le_bytes()); // XFS_LI_INODE
        ilf[2..4].copy_from_slice(&2u16.to_le_bytes()); // ilf_size = 2 ops (fmt + core)
        ilf[4..8].copy_from_slice(&0x001u32.to_le_bytes()); // ILOG_CORE
        ilf[16..24].copy_from_slice(&ino.to_le_bytes());
        (ilf, inode_bytes.to_vec())
    }

    fn build_buf_log_op(&self, blkno: i64) -> Vec<u8> {
        let mut blf = vec![0u8; 24];
        blf[0..2].copy_from_slice(&0x123Cu16.to_le_bytes()); // XFS_LI_BUF
        blf[2..4].copy_from_slice(&2u16.to_le_bytes()); // blf_size = 2 ops (fmt + buf)
        blf[8..16].copy_from_slice(&blkno.to_le_bytes());
        blf
    }
}

struct Fixture {
    bytes: Vec<u8>,
    live_hello: Vec<u8>,
    live_multi: Vec<u8>,
    live_btree: Vec<u8>,
    journal_deleted: Vec<u8>,
    orphan_deleted: Vec<u8>,
    partial_deleted: Vec<u8>,
}

/// Build a rich synthetic XFS v4 or v5 image exercising every required feature.
fn build_fixture(v5: bool) -> Fixture {
    let mut b = XfsBuilder::new(v5, 2, 128, if v5 { "XFS5TEST" } else { "XFS4TEST" });

    // AG 0 inode chunk at block 8 (aginos 64..127).
    let root_ino = b.make_ino(0, 64);
    let docs_ino = b.make_ino(0, 65);
    let deep_ino = b.make_ino(0, 66);
    let hello_ino = b.make_ino(0, 67);
    let multi_ino = b.make_ino(0, 68);
    let btree_ino = b.make_ino(0, 69);
    let sym_ino = b.make_ino(0, 70);
    let jdel_ino = b.make_ino(0, 71);
    let trim_ino = b.make_ino(0, 72);
    let partial_ino = b.make_ino(0, 73);
    let orphan_ino = b.make_ino(0, 74);

    // Superblocks (primary AG 0 + backup AG 1)
    b.write_superblock(0, root_ino);
    b.write_superblock(1, root_ino);

    // AGF / AGI / free-space & inode B+trees for AG 0 and AG 1
    b.write_agf(0, 1, 2, 30);
    b.write_alloc_leaf(0, 1, false, &[(90, 30)]);
    b.write_alloc_leaf(0, 2, true, &[(90, 30)]);
    // Mark inodes 71..74 free in inobt (still present in chunk!)
    let mut free_mask = !0u64;
    for slot in 0..=6u32 {
        free_mask &= !(1u64 << slot);
    }
    b.write_agi(0, 3, 11, free_mask.count_ones(), 74);
    b.write_inobt_leaf(0, 3, 64, free_mask);

    b.write_agf(1, 1, 2, 100);
    b.write_alloc_leaf(1, 1, false, &[(20, 100)]);
    b.write_alloc_leaf(1, 2, true, &[(20, 100)]);
    b.write_agi(1, 3, 0, 0, u32::MAX);
    b.write_inobt_leaf(1, 3, 0, !0u64);

    // File payloads
    let live_hello = b"Hello XFS world! Live file with xattr.\n".to_vec();
    let mut live_multi = vec![0x41u8; 4096];
    live_multi.extend_from_slice(&vec![0x42u8; 2000]);
    let mut live_btree = vec![0x58u8; 4096];
    live_btree.extend_from_slice(&vec![0x59u8; 1500]);
    let journal_deleted = b"Secret deleted document recovered via XFS circular log!\n".to_vec();
    let orphan_deleted = b"Orphan unlinked XFS file recovered via inode chunk scan!\n".to_vec();
    let partial_deleted = b"Overwritten deleted content collides with live block!\n".to_vec();

    // Place live data blocks in AG 0:
    //   20: hello.txt
    //   21: multi.bin extent 0, 24: multi.bin extent 1 (non-contiguous!)
    //   25: btree leaf block (BMAP/BMA3), 26: btree.bin ext 0, 27: btree.bin ext 1
    //   28: docs single-block dir (XD2B/XDB3)
    //   29: docs leaf dir block (XD2L/XDL3)
    b.write_block(0, 20, &live_hello);
    b.write_block(0, 21, &live_multi[..4096]);
    b.write_block(0, 24, &live_multi[4096..]);
    b.write_block(0, 26, &live_btree[..4096]);
    b.write_block(0, 27, &live_btree[4096..]);

    let bmap_leaf = b.build_bmap_leaf(
        btree_ino,
        &[(0, b.fsblock(0, 26), 1), (1, b.fsblock(0, 27), 1)],
    );
    b.write_block(0, 25, &bmap_leaf);

    // Deleted data blocks:
    //   30: journal-deleted secret.txt
    //   31: trimmed zeroed block
    //   32: orphan unlinked note.bin
    //   (partial_deleted points at block 20 which is now owned by live hello.txt!)
    b.write_block(0, 30, &journal_deleted);
    b.write_block(0, 32, &orphan_deleted);

    let times = (1_700_000_100, 1_700_000_200, 1_700_000_300, 1_700_000_050);

    // Root directory (shortform): docs/, hello.txt, hello_link.txt (hardlink), sym_hello
    let root_sf = b.build_shortform_dir(
        root_ino,
        &[
            (docs_ino, "docs", 2),
            (hello_ino, "hello.txt", 1),
            (hello_ino, "hello_link.txt", 1),
            (sym_ino, "sym_hello", 7),
        ],
    );
    let root_bytes = b.build_inode(
        root_ino,
        0o040755,
        1,
        3,
        root_sf.len() as u64,
        0,
        times,
        &root_sf,
        None,
        u32::MAX,
    );
    b.write_inode(0, 64, &root_bytes);

    // /docs (single-block dir XD2B / XDB3) -> nested/, multi.bin, btree.bin
    let docs_blk = b.build_dir_block(
        docs_ino,
        true,
        &[
            (deep_ino, "nested", 2),
            (multi_ino, "multi.bin", 1),
            (btree_ino, "btree.bin", 1),
        ],
    );
    b.write_block(0, 28, &docs_blk);
    let docs_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 28), 1);
    let docs_bytes = b.build_inode(
        docs_ino,
        0o040755,
        2,
        3,
        4096,
        1,
        times,
        &docs_ext,
        None,
        u32::MAX,
    );
    b.write_inode(0, 65, &docs_bytes);

    // /docs/nested (multi-block data + leaf dir block: XD2D/XDD3 + XD2L/XDL3)
    let deep_data = b.build_dir_block(deep_ino, false, &[(hello_ino, "nested_hello.txt", 1)]);
    let deep_leaf = b.build_dir_leaf(deep_ino, 1);
    b.write_block(0, 29, &deep_data);
    b.write_block(0, 33, &deep_leaf);
    let leaf_logical = (1u64 << 35) / u64::from(b.blocksize);
    let mut deep_exts = Vec::new();
    deep_exts.extend_from_slice(&pack_bmbt_rec(false, 0, b.fsblock(0, 29), 1));
    deep_exts.extend_from_slice(&pack_bmbt_rec(false, leaf_logical, b.fsblock(0, 33), 1));
    let deep_bytes = b.build_inode(
        deep_ino,
        0o040755,
        2,
        2,
        4096,
        2,
        times,
        &deep_exts,
        None,
        u32::MAX,
    );
    b.write_inode(0, 66, &deep_bytes);

    // hello.txt (live, hardlink nlink=3, shortform xattr user.tag=necrofs)
    let hello_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 20), 1);
    let hello_xa = b.build_shortform_xattr("tag", b"necrofs");
    let hello_bytes = b.build_inode(
        hello_ino,
        0o100644,
        2,
        3,
        live_hello.len() as u64,
        1,
        times,
        &hello_ext,
        Some((1, &hello_xa)),
        u32::MAX,
    );
    b.write_inode(0, 67, &hello_bytes);

    // multi.bin (live, 2 non-contiguous extents)
    let mut multi_exts = Vec::new();
    multi_exts.extend_from_slice(&pack_bmbt_rec(false, 0, b.fsblock(0, 21), 1));
    multi_exts.extend_from_slice(&pack_bmbt_rec(false, 1, b.fsblock(0, 24), 1));
    let multi_bytes = b.build_inode(
        multi_ino,
        0o100644,
        2,
        1,
        live_multi.len() as u64,
        2,
        times,
        &multi_exts,
        None,
        u32::MAX,
    );
    b.write_inode(0, 68, &multi_bytes);

    // btree.bin (live, BMAP/BMA3 B+tree extents)
    let btree_fork_len = usize::from(b.inodesize) - if v5 { 176 } else { 100 };
    let btree_fork = b.build_bmap_root(btree_fork_len, 0, b.fsblock(0, 25));
    let btree_bytes = b.build_inode(
        btree_ino,
        0o100644,
        3,
        1,
        live_btree.len() as u64,
        2,
        times,
        &btree_fork,
        None,
        u32::MAX,
    );
    b.write_inode(0, 69, &btree_bytes);

    // sym_hello (shortform symlink)
    let sym_target = b"hello.txt";
    let sym_bytes = b.build_inode(
        sym_ino,
        0o120777,
        1,
        1,
        sym_target.len() as u64,
        0,
        times,
        sym_target,
        None,
        u32::MAX,
    );
    b.write_inode(0, 70, &sym_bytes);

    // Pre-deletion inode snapshots written to the XFS circular journal log:
    let jdel_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 30), 1);
    let jdel_in = b.build_inode(
        jdel_ino,
        0o100644,
        2,
        1,
        journal_deleted.len() as u64,
        1,
        (1_700_001_000, 1_700_001_100, 1_700_001_200, 1_700_000_900),
        &jdel_ext,
        None,
        u32::MAX,
    );
    let trim_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 31), 1);
    let trim_in = b.build_inode(
        trim_ino,
        0o100644,
        2,
        1,
        128,
        1,
        (1_700_002_000, 1_700_002_100, 1_700_002_200, 1_700_001_900),
        &trim_ext,
        None,
        u32::MAX,
    );
    let partial_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 20), 1); // overlaps live hello.txt!
    let partial_in = b.build_inode(
        partial_ino,
        0o100644,
        2,
        1,
        partial_deleted.len() as u64,
        1,
        (1_700_003_000, 1_700_003_100, 1_700_003_200, 1_700_002_900),
        &partial_ext,
        None,
        u32::MAX,
    );

    // Journal directory block copy mapping `/docs/secret.txt -> jdel_ino`, `/docs/trimmed.bin -> trim_ino`, `/docs/partial.bin -> partial_ino`
    let jdir_blk = b.build_dir_block(
        docs_ino,
        true,
        &[
            (jdel_ino, "secret.txt", 1),
            (trim_ino, "trimmed.bin", 1),
            (partial_ino, "partial.bin", 1),
        ],
    );
    let (ilf1, in1) = b.build_inode_log_op(jdel_ino, &jdel_in);
    let (ilf2, in2) = b.build_inode_log_op(trim_ino, &trim_in);
    let (ilf3, in3) = b.build_inode_log_op(partial_ino, &partial_in);
    let blf = b.build_buf_log_op((28 * 4096 / 512) as i64);

    b.write_log_record(
        0,
        1,
        (1u64 << 32) | 1,
        &[
            (42, 0x01, &ilf1),
            (42, 0x00, &in1),
            (42, 0x00, &ilf2),
            (42, 0x00, &in2),
            (42, 0x00, &ilf3),
            (42, 0x00, &in3),
            (42, 0x00, &blf),
            (42, 0x02, &jdir_blk), // XLOG_COMMIT_TRANS
        ],
    );

    // Unlinked orphan inode sitting directly in AG 0 inode chunk (mode=0, nlink=0, intact extent!)
    let orphan_ext = pack_bmbt_rec(false, 0, b.fsblock(0, 32), 1);
    let orphan_in = b.build_inode(
        orphan_ino,
        0,
        2,
        0,
        orphan_deleted.len() as u64,
        1,
        (1_700_004_000, 1_700_004_100, 1_700_004_200, 1_700_003_900),
        &orphan_ext,
        None,
        u32::MAX,
    );
    b.write_inode(0, 74, &orphan_in);

    Fixture {
        bytes: b.data,
        live_hello,
        live_multi,
        live_btree,
        journal_deleted,
        orphan_deleted,
        partial_deleted,
    }
}

fn write_image(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write xfs fixture");
    path
}

fn find_file<'a>(files: &'a [Value], needle: &str) -> &'a Value {
    files
        .iter()
        .find(|f| f["path"].as_str().is_some_and(|p| p.ends_with(needle)))
        .unwrap_or_else(|| panic!("file {needle} not found in {files:#?}"))
}

#[test]
fn xfs_v5_end_to_end_live_journal_orphan_only_dump_timeline_check() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(true);
    let img = write_image(dir.path(), "xfs5.img", &fx.bytes);
    let img_s = img.to_str().unwrap();

    // 1) devices --source
    let (out, dev) = run_json(&["devices", "--source", img_s]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reg = &dev["regions"][0];
    assert_eq!(reg["fs"], "xfs");
    assert_eq!(reg["readable"], true);
    assert_eq!(reg["label"], "XFS5TEST");

    // 2) inspect --live-tree
    let (out, insp) = run_json(&["inspect", "--source", img_s, "--live-tree", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(insp["filesystem"], "xfs");
    assert_eq!(insp["xfs_version"], 5);
    assert_eq!(insp["sb_crc_ok"], true);
    assert_eq!(insp["label"], "XFS5TEST");
    assert_eq!(insp["journal"]["present"], true);
    assert_eq!(insp["journal"]["crc_ok"], 1);
    let tree = insp["live_tree"].as_array().unwrap();
    let hello_entry = find_file(tree, "/hello.txt");
    assert_eq!(hello_entry["sha256"], sha256_hex(&fx.live_hello));
    assert_eq!(hello_entry["nlink"], 3);
    assert_eq!(hello_entry["xattrs"], serde_json::json!(["user.tag"]));
    assert_eq!(hello_entry["crtime"], 1_700_000_050);
    assert_eq!(
        find_file(tree, "/docs/multi.bin")["sha256"],
        sha256_hex(&fx.live_multi)
    );
    assert_eq!(
        find_file(tree, "/docs/btree.bin")["sha256"],
        sha256_hex(&fx.live_btree)
    );
    assert_eq!(find_file(tree, "/sym_hello")["symlink_target"], "hello.txt");
    assert!(
        tree.iter()
            .any(|e| e["path"] == "/docs/nested/nested_hello.txt")
    );

    // 3) plan
    let plan_target = dir.path().join("plan_out");
    let (out, plan) = run_json(&[
        "plan",
        "--source",
        img_s,
        "--target",
        plan_target.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        plan["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "XFS_EVIDENCE")
    );

    // 4) journal
    let (out, jrep) = run_json(&["journal", "--source", img_s, "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(jrep["filesystem"], "xfs");
    assert_eq!(jrep["journal"]["records"], 1);
    assert_eq!(jrep["journal"]["committed_records"], 1);
    assert_eq!(jrep["journal"]["inode_copies"], 3);
    assert_eq!(jrep["journal"]["dir_entries"], 3);

    // 5) scan --full & filter
    let cat = dir.path().join("xfs5.sqlite");
    let cat_s = cat.to_str().unwrap();
    let (out, scan) = run_json(&[
        "scan",
        "--full",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(scan["filesystem"], "xfs");
    assert!(scan["verified"].as_u64().unwrap() >= 1);

    let (out, filt) = run_json(&["filter", "--source", img_s, "--catalog", cat_s]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let files = filt["files"].as_array().unwrap();

    let sec = find_file(files, "/docs/secret.txt");
    assert_eq!(sec["engine"], "journal");
    assert_eq!(sec["status"], "VERIFIED");
    assert_eq!(sec["content_sha256"], sha256_hex(&fx.journal_deleted));
    assert!(sec["content_sha1"].is_string());
    assert!(sec["content_md5"].is_string());
    assert!(sec["entropy"].is_f64());
    assert!(sec["mime"].is_string());

    let trim = find_file(files, "/docs/trimmed.bin");
    assert_eq!(trim["engine"], "journal");
    assert_eq!(trim["status"], "TRIMMED_SUSPECT");

    let part = find_file(files, "/docs/partial.bin");
    assert_eq!(part["engine"], "journal");
    assert_eq!(part["status"], "PARTIAL");
    assert!(!part["damaged_ranges"].as_array().unwrap().is_empty());
    let _ = &fx.partial_deleted;

    let orph = find_file(files, "inode_74");
    assert_eq!(orph["engine"], "orphan");
    assert_eq!(orph["confidence"], "MAPPED_ORPHAN");
    assert_eq!(orph["content_sha256"], sha256_hex(&fx.orphan_deleted));

    // 6) scan --quick
    let (out, quick) = run_json(&[
        "scan",
        "--quick",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(quick["filesystem"], "xfs");
    assert_eq!(quick["conclusion"], "DELETED_ENTRIES_FOUND");

    // 7) targeted scan --only (skips source hash)
    let (out, targ) = run_json(&[
        "scan",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--only",
        "secret.txt",
        "--only",
        "multi.bin",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(targ["scan_kind"], "targeted");
    assert!(targ["source_sha256"].is_null());
    let tfiles = targ["files"].as_array().unwrap();
    assert_eq!(tfiles.len(), 2);
    assert!(tfiles.iter().any(|f| f["path"] == "/docs/secret.txt"));
    assert!(tfiles.iter().any(|f| f["path"] == "/docs/multi.bin"));

    // 8) timeline (json & bodyfile)
    let (out, tl) = run_json(&["timeline", "--source", img_s, "--format", "json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        tl.as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "/docs/secret.txt")
    );
    let bf_out = necrofs()
        .args(["timeline", "--source", img_s, "--format", "bodyfile"])
        .output()
        .unwrap();
    assert!(bf_out.status.success());
    let bf_text = String::from_utf8_lossy(&bf_out.stdout);
    assert!(bf_text.contains("|/docs/secret.txt|"));

    // 9) dump (full) & SHA-256 verification
    let dump_dir = dir.path().join("recovered");
    let (out, drep) = run_json(&[
        "dump",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--target",
        dump_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(drep["files"].as_array().unwrap().len() >= 6);
    assert_eq!(
        sha256_hex(&fs::read(dump_dir.join("files/docs/secret.txt")).unwrap()),
        sha256_hex(&fx.journal_deleted)
    );
    assert_eq!(
        sha256_hex(&fs::read(dump_dir.join("files/docs/multi.bin")).unwrap()),
        sha256_hex(&fx.live_multi)
    );
    assert_eq!(
        sha256_hex(&fs::read(dump_dir.join("files/docs/btree.bin")).unwrap()),
        sha256_hex(&fx.live_btree)
    );
    assert_eq!(
        sha256_hex(&fs::read(dump_dir.join("files_partial/lost+found/inode_74")).unwrap()),
        sha256_hex(&fx.orphan_deleted)
    );

    // 10) targeted dump --only
    let only_dir = dir.path().join("only_out");
    let (out, _) = run_json(&[
        "dump",
        "--source",
        img_s,
        "--catalog",
        dir.path().join("unused.sqlite").to_str().unwrap(),
        "--only",
        "secret.txt",
        "--target",
        only_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        sha256_hex(&fs::read(only_dir.join("files/docs/secret.txt")).unwrap()),
        sha256_hex(&fx.journal_deleted)
    );

    // 11) read-only check passes cleanly on intact v5 image
    let (out, chk) = run_json(&["check", "--source", img_s, "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(chk["filesystem"], "xfs");
    assert_eq!(chk["ok"], true, "issues={:#?}", chk["issues"]);
    assert_eq!(chk["repair_supported"], false);
    assert_eq!(chk["bytes_written"], 0);

    // 12) check --repair is honestly refused with XFS_REPAIR_UNSUPPORTED
    let rep_out = necrofs()
        .args(["check", "--source", img_s, "--repair", "--dry-run"])
        .output()
        .unwrap();
    assert!(!rep_out.status.success());
    assert!(
        String::from_utf8_lossy(&rep_out.stderr).contains("XFS_REPAIR_UNSUPPORTED"),
        "stderr={}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
}

#[test]
fn xfs_v4_and_corrupt_v5_crc32c_detection() {
    let dir = tempfile::tempdir().unwrap();
    // v4 image end-to-end (no CRC32C)
    let fx4 = build_fixture(false);
    let img4 = write_image(dir.path(), "xfs4.img", &fx4.bytes);
    let img4_s = img4.to_str().unwrap();

    let (out, insp4) = run_json(&["inspect", "--source", img4_s, "--live-tree", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(insp4["filesystem"], "xfs");
    assert_eq!(insp4["xfs_version"], 4);
    assert!(insp4["sb_crc_ok"].is_null());
    assert_eq!(
        find_file(insp4["live_tree"].as_array().unwrap(), "/docs/btree.bin")["sha256"],
        sha256_hex(&fx4.live_btree)
    );

    let (out, chk4) = run_json(&["check", "--source", img4_s, "--json"]);
    assert!(out.status.success());
    assert_eq!(chk4["ok"], true, "issues={:#?}", chk4["issues"]);

    // Corrupt v5 primary superblock CRC32C (flip byte in label, leaving geometry valid)
    let mut bad_sb = build_fixture(true).bytes;
    bad_sb[0x6C] ^= 0xFF;
    let bad_sb_img = write_image(dir.path(), "bad_sb.img", &bad_sb);
    let (out, chk_bad) = run_json(&["check", "--source", bad_sb_img.to_str().unwrap(), "--json"]);
    assert!(out.status.success());
    assert_eq!(chk_bad["filesystem"], "xfs");
    assert_eq!(chk_bad["ok"], false);
    assert!(
        chk_bad["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "XFS_SB_CHECKSUM_BAD"),
        "issues={:#?}",
        chk_bad["issues"]
    );

    // Corrupt AG 0 AGF, AGI, and inode CRC32C
    let mut bad_meta = build_fixture(true).bytes;
    bad_meta[512 + 0x38] ^= 0x01; // AGF longest
    bad_meta[1024 + 0x20] ^= 0x01; // AGI newino
    bad_meta[8 * 4096 + 512 * 3 + 0x58] ^= 0x01; // hello.txt inode dmstate
    let bad_meta_img = write_image(dir.path(), "bad_meta.img", &bad_meta);
    let (out, chk_meta) = run_json(&[
        "check",
        "--source",
        bad_meta_img.to_str().unwrap(),
        "--json",
    ]);
    assert!(out.status.success());
    assert_eq!(chk_meta["ok"], false);
    let codes: Vec<&str> = chk_meta["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["code"].as_str())
        .collect();
    assert!(codes.contains(&"XFS_AGF_CHECKSUM_BAD"), "codes={codes:?}");
    assert!(codes.contains(&"XFS_AGI_CHECKSUM_BAD"), "codes={codes:?}");
    assert!(codes.contains(&"XFS_INODE_CHECKSUM_BAD"), "codes={codes:?}");
}

#[test]
fn xfs_gpt_partition_backup_corruption_wrap_and_aux_checks() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(true);

    // 1) Wrap XFS v5 image inside a minimal GPT disk at LBA 2048 (offset 1 MiB) and verify devices/inspect.
    let part_lba = 2048u64;
    let part_sectors = (fx.bytes.len() as u64).div_ceil(512);
    let total_lbas = part_lba + part_sectors + 64;
    let mut disk = vec![0u8; (total_lbas * 512) as usize];
    // Protective MBR at LBA 0
    disk[0x1BE + 4] = 0xEE;
    disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
    disk[0x1FE..0x200].copy_from_slice(&[0x55, 0xAA]);
    // Primary GPT entry array at LBA 2 (128 entries * 128 bytes = 32 sectors)
    let entries_off = 2 * 512;
    let mut entries = vec![0u8; 128 * 128];
    // Linux filesystem GUID (0FC63DAF-8483-4772-8E79-3D69D8477DE4 in mixed-endian GPT layout)
    let linux_guid: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    entries[0..16].copy_from_slice(&linux_guid);
    entries[16..32].fill(0x5A);
    entries[32..40].copy_from_slice(&part_lba.to_le_bytes());
    entries[40..48].copy_from_slice(&(part_lba + part_sectors - 1).to_le_bytes());
    disk[entries_off..entries_off + entries.len()].copy_from_slice(&entries);
    // Primary GPT header at LBA 1
    let mut hdr = vec![0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    hdr[32..40].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&(total_lbas - 34).to_le_bytes());
    hdr[56..72].fill(0x3C);
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    let entries_crc = ieee_crc32(&entries);
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = ieee_crc32(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    disk[512..1024].copy_from_slice(&hdr);
    // Backup GPT entries & header at end
    let backup_entries_lba = total_lbas - 33;
    let be_off = (backup_entries_lba * 512) as usize;
    disk[be_off..be_off + entries.len()].copy_from_slice(&entries);
    let mut bhdr = hdr.clone();
    bhdr[16..20].fill(0);
    bhdr[24..32].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    bhdr[32..40].copy_from_slice(&1u64.to_le_bytes());
    bhdr[72..80].copy_from_slice(&backup_entries_lba.to_le_bytes());
    let bhdr_crc = ieee_crc32(&bhdr[..92]);
    bhdr[16..20].copy_from_slice(&bhdr_crc.to_le_bytes());
    let bh_off = ((total_lbas - 1) * 512) as usize;
    disk[bh_off..bh_off + 512].copy_from_slice(&bhdr);
    // Partition payload
    let p_off = (part_lba * 512) as usize;
    disk[p_off..p_off + fx.bytes.len()].copy_from_slice(&fx.bytes);

    let disk_img = write_image(dir.path(), "gpt_xfs.img", &disk);
    let disk_s = disk_img.to_str().unwrap();
    let (out, dev) = run_json(&["devices", "--source", disk_s]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p1 = dev["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["origin"] == "gpt" && r["partition"] == 1)
        .expect("gpt partition 1");
    assert_eq!(p1["fs"], "xfs");
    assert_eq!(p1["readable"], true);

    let (out, insp) = run_json(&["inspect", "--source", disk_s, "--partition", "1", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(insp["filesystem"], "xfs");
    assert_eq!(insp["label"], "XFS5TEST");

    // 2) Corrupt backup superblock in AG 1, dir block 28 CRC32C, and BMAP leaf block 25 CRC32C.
    let mut bad = fx.bytes.clone();
    bad[128 * 4096 + 0x6C] ^= 0x01; // AG 1 backup SB label
    bad[28 * 4096 + 0x08] ^= 0x01; // /docs XDB3 blkno
    bad[25 * 4096 + 0x18] ^= 0x01; // btree.bin BMA3 blkno
    let bad_img = write_image(dir.path(), "bad_backup_dir_bmap.img", &bad);
    let (out, chk) = run_json(&["check", "--source", bad_img.to_str().unwrap(), "--json"]);
    assert!(out.status.success());
    assert_eq!(chk["ok"], false);
    let codes: Vec<&str> = chk["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["code"].as_str())
        .collect();
    assert!(
        codes.contains(&"XFS_BACKUP_SB_CHECKSUM_BAD"),
        "codes={codes:?}"
    );
    assert!(codes.contains(&"XFS_DIR_CHECKSUM_BAD"), "codes={codes:?}");
    assert!(codes.contains(&"XFS_EXTENT_INVALID"), "codes={codes:?}");

    // 3) Multiple cycle numbers in circular log trigger XFS_LOG_WRAPPED warning.
    let mut b = XfsBuilder::new(true, 1, 128, "WRAPTEST");
    let root_ino = b.make_ino(0, 64);
    b.write_superblock(0, root_ino);
    b.write_agf(0, 1, 2, 10);
    b.write_alloc_leaf(0, 1, false, &[(90, 10)]);
    b.write_alloc_leaf(0, 2, true, &[(90, 10)]);
    b.write_agi(0, 3, 1, 63, u32::MAX);
    b.write_inobt_leaf(0, 3, 64, !1u64);
    let root_sf = b.build_shortform_dir(root_ino, &[]);
    let root_bytes = b.build_inode(
        root_ino,
        0o040755,
        1,
        2,
        root_sf.len() as u64,
        0,
        (100, 100, 100, 100),
        &root_sf,
        None,
        u32::MAX,
    );
    b.write_inode(0, 64, &root_bytes);
    b.write_log_record(0, 2, (2u64 << 32) | 1, &[(1, 0x02, b"TRAN")]);
    b.write_log_record(1024, 1, (1u64 << 32) | 2, &[(2, 0x02, b"TRAN")]);
    let wrap_img = write_image(dir.path(), "wrap.img", &b.data);
    let (out, jrep) = run_json(&["journal", "--source", wrap_img.to_str().unwrap(), "--json"]);
    assert!(out.status.success());
    assert_eq!(jrep["journal"]["wrapped"], true);
    assert_eq!(jrep["journal"]["records"], 2);
    assert!(
        jrep["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.starts_with("XFS_LOG_WRAPPED")))
    );
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
