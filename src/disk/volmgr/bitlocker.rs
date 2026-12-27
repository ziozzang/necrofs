//! Read-only Microsoft BitLocker (`-FVE-FS-`) decryption layer.
//!
//! Supports user-supplied **48-digit Microsoft Recovery Password** via BitLocker stretched
//! SHA-256 key derivation (`0x100000` rounds), AES-CCM VMK/FVEK unwrap, and **AES-128/256-XTS**
//! sector decryption with optional relocated volume header (`vol_header_offset`).
//!
//! Legacy AES-CBC / Elephant diffuser volumes and volumes lacking a recovery-password
//! protector (e.g., TPM-only) are refused honestly with `UNLOCK_FAILED` (exit 20).
//! Zero GPL source code used. Zero brute-force. Recovery keys are never echoed.

use super::{
    UnlockOptions,
    crypto::{
        BITLOCKER_STRETCH_ITERS, XtsKey, bitlocker_recovery_stretch_key, ccm_decrypt_detached,
        parse_bitlocker_recovery_password,
    },
};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde_json::{Value, json};

const FVE_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
const SECTOR: u64 = 512;
const MAX_FVE_METADATA_BYTES: usize = 1024 * 1024;

// Public BitLocker encryption method identifiers (libbde / public format docs).
const ENC_AES_128_XTS: u32 = 0x8004;
const ENC_AES_256_XTS: u32 = 0x8005;

// Public BitLocker FVE metadata entry types and value types.
const ENTRY_TYPE_VMK: u16 = 0x0002;
const ENTRY_TYPE_FVEK: u16 = 0x0003;
const VALUE_TYPE_STRETCH_KEY: u16 = 0x0003;
const VALUE_TYPE_AES_CCM_KEY: u16 = 0x0005;
const VALUE_TYPE_VMK: u16 = 0x0008;
const PROTECTION_RECOVERY_PASSWORD: u16 = 0x0800;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn format_guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Detect the `-FVE-FS-` BitLocker signature at offset 3 of sector 0.
pub(crate) fn probe(reader: &BlockReader) -> Option<Vec<u64>> {
    if reader.length < SECTOR {
        return None;
    }
    let mut vbr = [0u8; 512];
    reader.read_shared(0, &mut vbr).ok()?;
    if vbr.get(3..11) != Some(FVE_SIGNATURE.as_slice()) {
        return None;
    }
    let mut offsets = Vec::new();
    for pos in [0xb0usize, 0xb8, 0xc0] {
        if let Some(off) = le64(&vbr, pos)
            && off > 0
            && off.saturating_add(112) <= reader.length
            && !offsets.contains(&off)
        {
            offsets.push(off);
        }
    }
    Some(offsets)
}

struct EncryptedKeyBlob {
    nonce: [u8; 12],
    tag: [u8; 16],
    ciphertext: Vec<u8>,
}

struct RecoveryProtector {
    guid: String,
    salt: [u8; 16],
    encrypted_vmk: EncryptedKeyBlob,
}

struct FveMetadata {
    version: u16,
    volume_guid: String,
    encryption_method: u32,
    encrypted_volume_size: u64,
    num_vol_header_sectors: u32,
    vol_header_offset: u64,
    recovery_protectors: Vec<RecoveryProtector>,
    total_vmk_count: usize,
    encrypted_fvek: Option<EncryptedKeyBlob>,
}

fn parse_aes_ccm_blob(payload: &[u8]) -> Option<EncryptedKeyBlob> {
    if payload.len() <= 28 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&payload[0..12]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&payload[12..28]);
    let ciphertext = payload[28..].to_vec();
    Some(EncryptedKeyBlob {
        nonce,
        tag,
        ciphertext,
    })
}

fn parse_fve_block(reader: &BlockReader, offset: u64) -> Option<FveMetadata> {
    if offset.checked_add(112)? > reader.length {
        return None;
    }
    let mut blk_hdr = [0u8; 64];
    reader.read_shared(offset, &mut blk_hdr).ok()?;
    if blk_hdr.get(0..8) != Some(FVE_SIGNATURE.as_slice()) {
        return None;
    }
    let version = le16(&blk_hdr, 0x0a)?;
    let encrypted_volume_size = le64(&blk_hdr, 0x10)?;
    let num_vol_header_sectors = le32(&blk_hdr, 0x1c)?;
    let vol_header_offset = le64(&blk_hdr, 0x38)?;

    let mut meta_hdr = [0u8; 48];
    reader.read_shared(offset + 64, &mut meta_hdr).ok()?;
    let metadata_size = le32(&meta_hdr, 0x00)? as usize;
    let header_size = le32(&meta_hdr, 0x08)? as usize;
    if metadata_size < header_size
        || header_size < 48
        || metadata_size > MAX_FVE_METADATA_BYTES
        || offset.checked_add(64 + metadata_size as u64)? > reader.length
    {
        return None;
    }
    let volume_guid = format_guid(&meta_hdr[0x10..0x20]);
    let encryption_method = le32(&meta_hdr, 0x24)?;

    let mut meta = vec![0u8; metadata_size];
    reader.read_shared(offset + 64, &mut meta).ok()?;

    let mut recovery_protectors = Vec::new();
    let mut total_vmk_count = 0usize;
    let mut encrypted_fvek = None;

    let mut pos = header_size;
    while pos + 8 <= meta.len() {
        let entry_size = le16(&meta, pos)? as usize;
        let entry_type = le16(&meta, pos + 2)?;
        let value_type = le16(&meta, pos + 4)?;
        if entry_size < 8 || pos + entry_size > meta.len() {
            break;
        }
        let body = &meta[pos + 8..pos + entry_size];
        if entry_type == ENTRY_TYPE_VMK && value_type == VALUE_TYPE_VMK && body.len() >= 28 {
            total_vmk_count += 1;
            let guid = format_guid(&body[0..16]);
            let protection_type = le16(body, 24).unwrap_or(0);
            if protection_type == PROTECTION_RECOVERY_PASSWORD {
                let mut salt = None;
                let mut vmk_blob = None;
                let mut sub = 28usize;
                while sub + 8 <= body.len() {
                    let s_len = le16(body, sub).unwrap_or(0) as usize;
                    let s_vtype = le16(body, sub + 4).unwrap_or(0);
                    if s_len < 8 || sub + s_len > body.len() {
                        break;
                    }
                    let s_body = &body[sub + 8..sub + s_len];
                    if s_vtype == VALUE_TYPE_STRETCH_KEY && s_body.len() >= 20 {
                        let mut st = [0u8; 16];
                        st.copy_from_slice(&s_body[4..20]);
                        salt = Some(st);
                    } else if s_vtype == VALUE_TYPE_AES_CCM_KEY {
                        vmk_blob = parse_aes_ccm_blob(s_body);
                    }
                    sub += s_len;
                }
                if let (Some(salt), Some(encrypted_vmk)) = (salt, vmk_blob) {
                    recovery_protectors.push(RecoveryProtector {
                        guid,
                        salt,
                        encrypted_vmk,
                    });
                }
            }
        } else if entry_type == ENTRY_TYPE_FVEK && value_type == VALUE_TYPE_AES_CCM_KEY {
            encrypted_fvek = parse_aes_ccm_blob(body);
        }
        pos += entry_size;
    }

    Some(FveMetadata {
        version,
        volume_guid,
        encryption_method,
        encrypted_volume_size,
        num_vol_header_sectors,
        vol_header_offset,
        recovery_protectors,
        total_vmk_count,
        encrypted_fvek,
    })
}

fn find_metadata(reader: &BlockReader) -> Result<FveMetadata> {
    let offsets =
        probe(reader).ok_or_else(|| Error::Invalid("source is not a BitLocker volume".into()))?;
    for off in offsets {
        if let Some(meta) = parse_fve_block(reader, off) {
            return Ok(meta);
        }
    }
    Err(Error::Unlock(
        "UNLOCK_FAILED: encrypted BitLocker volume contains no readable FVE metadata block".into(),
    ))
}

/// Extract raw key bytes from either a BitLocker key datum (`[len: u32, ver: u32, enc: u32, key...]`)
/// or directly when the decrypted AES-CCM payload is already the exact key length.
fn unwrap_key_datum(plain: &[u8], expected_lens: &[usize]) -> Option<Vec<u8>> {
    if plain.len() >= 12 {
        let datum_len = le32(plain, 0)? as usize;
        if datum_len == plain.len() {
            let key = &plain[12..];
            if expected_lens.contains(&key.len()) {
                return Some(key.to_vec());
            }
        }
    }
    if expected_lens.contains(&plain.len()) {
        return Some(plain.to_vec());
    }
    None
}

/// Opened read-only BitLocker AES-128/256-XTS volume.
pub(crate) struct BitLockerVolume {
    reader: BlockReader,
    xts: XtsKey,
    volume_size: u64,
    num_vol_header_sectors: u64,
    vol_header_offset: u64,
    warnings: Vec<String>,
}

impl BitLockerVolume {
    pub(crate) fn format(&self) -> &'static str {
        "bitlocker-xts"
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.volume_size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn primary_reader(&self) -> &BlockReader {
        &self.reader
    }

    fn read_sector(&self, sector_idx: u64, out: &mut [u8; 512]) -> Result<()> {
        let phys_off = if self.vol_header_offset != 0 && sector_idx < self.num_vol_header_sectors {
            self.vol_header_offset
                .checked_add(sector_idx * SECTOR)
                .ok_or_else(|| Error::Invalid("BitLocker volume header offset overflow".into()))?
        } else {
            sector_idx
                .checked_mul(SECTOR)
                .ok_or_else(|| Error::Invalid("BitLocker sector offset overflow".into()))?
        };
        self.reader.read_shared(phys_off, out)?;
        self.xts.decrypt_sector(sector_idx as u128, out)?;
        Ok(())
    }

    pub(crate) fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        let mut sec_buf = [0u8; 512];
        while done < out.len() {
            let cur = offset + done as u64;
            let sector_idx = cur / SECTOR;
            let skip = (cur % SECTOR) as usize;
            let take = (out.len() - done).min(512 - skip);
            self.read_sector(sector_idx, &mut sec_buf)?;
            out[done..done + take].copy_from_slice(&sec_buf[skip..skip + take]);
            done += take;
        }
        super::crypto::zeroize(&mut sec_buf);
        Ok(())
    }
}

/// Unlock a BitLocker AES-128/256-XTS volume with a user-supplied 48-digit recovery password.
pub(crate) fn open(reader: BlockReader, unlock: &UnlockOptions) -> Result<BitLockerVolume> {
    let meta = find_metadata(&reader)?;
    let fvek_len = match meta.encryption_method {
        ENC_AES_128_XTS => 32usize,
        ENC_AES_256_XTS => 64usize,
        other => {
            return Err(Error::Unlock(format!(
                "UNLOCK_FAILED: BitLocker encryption method 0x{other:04x} is not supported (only AES-128-XTS 0x8004 and AES-256-XTS 0x8005 are supported; legacy AES-CBC/Elephant volumes are refused)"
            )));
        }
    };
    if meta.recovery_protectors.is_empty() {
        return Err(Error::Unlock(
            "UNLOCK_FAILED: BitLocker volume has no 48-digit recovery-password protector (TPM-only or password-only volumes are not supported without a recovery password)"
                .into(),
        ));
    }
    let Some(fvek_blob) = meta.encrypted_fvek else {
        return Err(Error::Invalid(
            "BitLocker FVE metadata is missing the encrypted FVEK entry".into(),
        ));
    };
    let Some(raw_pw) = unlock.load_recovery_key()? else {
        return Err(Error::Unlock(
            "UNLOCK_FAILED: BitLocker volume requires --recovery-key-file, --recovery-key, or NECROFS_RECOVERY_KEY (48-digit Microsoft recovery password)"
                .into(),
        ));
    };
    let pw_str = std::str::from_utf8(raw_pw.as_slice()).map_err(|_| {
        Error::Unlock(
            "UNLOCK_FAILED: BitLocker recovery password must be valid ASCII digits".into(),
        )
    })?;
    let recovery_key_16 = parse_bitlocker_recovery_password(pw_str)?;

    let mut vmk_32 = None;
    for prot in &meta.recovery_protectors {
        let stretch =
            bitlocker_recovery_stretch_key(&recovery_key_16, &prot.salt, BITLOCKER_STRETCH_ITERS);
        if let Some(plain_vmk) = ccm_decrypt_detached(
            stretch.as_slice(),
            &prot.encrypted_vmk.nonce,
            &[],
            &prot.encrypted_vmk.ciphertext,
            &prot.encrypted_vmk.tag,
        )? && let Some(raw_vmk) = unwrap_key_datum(plain_vmk.as_slice(), &[32])
        {
            vmk_32 = Some(super::crypto::SecretBytes::new(raw_vmk));
            break;
        }
    }
    let Some(vmk) = vmk_32 else {
        return Err(Error::Unlock(
            "UNLOCK_FAILED: BitLocker recovery password did not unlock any protector".into(),
        ));
    };

    let Some(plain_fvek) = ccm_decrypt_detached(
        vmk.as_slice(),
        &fvek_blob.nonce,
        &[],
        &fvek_blob.ciphertext,
        &fvek_blob.tag,
    )?
    else {
        return Err(Error::Unlock(
            "UNLOCK_FAILED: BitLocker VMK failed to authenticate FVEK".into(),
        ));
    };
    let fvek_raw = unwrap_key_datum(plain_fvek.as_slice(), &[fvek_len])
        .map(super::crypto::SecretBytes::new)
        .ok_or_else(|| Error::Invalid("BitLocker decrypted FVEK has unexpected length".into()))?;
    let xts = XtsKey::new(fvek_raw.as_slice())?;
    let volume_size = if meta.encrypted_volume_size > 0 {
        meta.encrypted_volume_size.min(reader.length)
    } else {
        reader.length
    };
    let volume_size = (volume_size / SECTOR) * SECTOR;
    if volume_size == 0 {
        return Err(Error::Invalid(
            "BitLocker volume has zero usable size".into(),
        ));
    }
    Ok(BitLockerVolume {
        reader,
        xts,
        volume_size,
        num_vol_header_sectors: u64::from(meta.num_vol_header_sectors),
        vol_header_offset: meta.vol_header_offset,
        warnings: Vec::new(),
    })
}

/// Produce non-secret JSON metadata describing a BitLocker volume for `devices --source`.
pub(crate) fn describe(reader: &BlockReader) -> Option<Value> {
    let meta = find_metadata(reader).ok()?;
    let method = match meta.encryption_method {
        ENC_AES_128_XTS => "aes-128-xts",
        ENC_AES_256_XTS => "aes-256-xts",
        0x8000 => "aes-128-cbc-elephant",
        0x8001 => "aes-256-cbc-elephant",
        0x8002 => "aes-128-cbc",
        0x8003 => "aes-256-cbc",
        _ => "unknown",
    };
    let protector_guids: Vec<&str> = meta
        .recovery_protectors
        .iter()
        .map(|p| p.guid.as_str())
        .collect();
    Some(json!({
        "kind": "bitlocker",
        "version": meta.version,
        "volume_guid": meta.volume_guid,
        "encryption_method": method,
        "encryption_method_code": format!("0x{:04x}", meta.encryption_method),
        "vmk_count": meta.total_vmk_count,
        "recovery_protector_count": meta.recovery_protectors.len(),
        "recovery_protector_guids": protector_guids,
    }))
}
