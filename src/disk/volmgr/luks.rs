//! Read-only LUKS1 and LUKS2 decryption layer using strictly user-supplied keys.
//!
//! Supports:
//! - LUKS1 binary header (`LUKS\xba\xbe` v1), PBKDF2-SHA1/SHA256/SHA512, AF-merge, AES-128/256-XTS (`plain64`).
//! - LUKS2 binary header (`LUKS\xba\xbe` v2 + `SKUL\xba\xbe` backup) + JSON metadata,
//!   PBKDF2-SHA256/SHA512 and Argon2i/Argon2id keyslots, AF-merge, AES-128/256-XTS (`plain64`).
//! - Raw master key via `--key-file` (verified against the header digest).
//!
//! Zero GPL source code used. Zero brute-force. Secrets are zeroized on drop and never echoed.

use super::{
    UnlockOptions,
    crypto::{Argon2Variant, HashAlg, SecretBytes, XtsKey, af_merge, argon2, ct_eq, pbkdf2},
};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde_json::{Value, json};

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS2_BACKUP_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
const LUKS1_SLOT_ACTIVE: u32 = 0x00ac_71f3;
const LUKS1_HEADER_SIZE: usize = 592;
const LUKS2_BIN_HEADER_SIZE: usize = 4096;
const MAX_LUKS2_HEADER_SIZE: u64 = 16 * 1024 * 1024;
const MAX_KEYSLOT_MATERIAL_BYTES: u64 = 16 * 1024 * 1024;
const SECTOR_512: u64 = 512;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_owned()
}

/// Standard RFC 4648 base64 decoder (ignores ASCII whitespace).
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => {
                return Err(Error::Invalid(
                    "invalid base64 character in LUKS2 metadata".into(),
                ));
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum LuksVersion {
    V1,
    V2,
}

/// Quickly detect a LUKS1 or LUKS2 magic header at offset 0.
pub(crate) fn probe(reader: &BlockReader) -> Option<LuksVersion> {
    if reader.length < 8 {
        return None;
    }
    let mut head = [0u8; 8];
    reader.read_shared(0, &mut head).ok()?;
    if head.get(0..6) != Some(LUKS_MAGIC.as_slice()) {
        return None;
    }
    match be16(&head, 6)? {
        1 => Some(LuksVersion::V1),
        2 => Some(LuksVersion::V2),
        _ => None,
    }
}

/// Opened read-only LUKS1 or LUKS2 volume decrypting sectors on the fly.
pub(crate) struct LuksVolume {
    reader: BlockReader,
    version: LuksVersion,
    xts: XtsKey,
    payload_offset: u64,
    payload_size: u64,
    sector_size: usize,
    iv_tweak: u128,
    warnings: Vec<String>,
}

impl LuksVolume {
    pub(crate) fn format(&self) -> &'static str {
        match self.version {
            LuksVersion::V1 => "luks1",
            LuksVersion::V2 => "luks2",
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.payload_size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn primary_reader(&self) -> &BlockReader {
        &self.reader
    }

    pub(crate) fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let sec = self.sector_size as u64;
        let first_sector = offset / sec;
        let last_byte = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("LUKS read offset overflow".into()))?;
        let last_sector = last_byte.div_ceil(sec);
        let num_sectors = (last_sector - first_sector) as usize;
        let total_aligned = num_sectors
            .checked_mul(self.sector_size)
            .ok_or_else(|| Error::Invalid("LUKS aligned buffer overflow".into()))?;
        let aligned_start = self
            .payload_offset
            .checked_add(first_sector * sec)
            .ok_or_else(|| Error::Invalid("LUKS physical offset overflow".into()))?;
        let mut buf = vec![0u8; total_aligned];
        self.reader.read_shared(aligned_start, &mut buf)?;
        for s_idx in 0..num_sectors {
            let tweak = self
                .iv_tweak
                .wrapping_add((first_sector + s_idx as u64) as u128);
            let slice = &mut buf[s_idx * self.sector_size..(s_idx + 1) * self.sector_size];
            self.xts.decrypt_sector(tweak, slice)?;
        }
        let skip = (offset % sec) as usize;
        out.copy_from_slice(&buf[skip..skip + out.len()]);
        super::crypto::zeroize(&mut buf);
        Ok(())
    }
}

fn decrypt_keyslot_raw(
    derived_key: &[u8],
    ciphertext: &[u8],
    encryption: &str,
) -> Result<SecretBytes> {
    let enc = encryption.trim().to_ascii_lowercase();
    if enc != "aes-xts-plain64" && enc != "aes-xts-plain" {
        return Err(Error::Invalid(format!(
            "LUKS_CIPHER_UNSUPPORTED: unsupported keyslot cipher '{encryption}'"
        )));
    }
    let xts = XtsKey::new(derived_key)?;
    if !ciphertext.len().is_multiple_of(512) {
        return Err(Error::Invalid(
            "LUKS keyslot material size is not a multiple of 512 bytes".into(),
        ));
    }
    let mut plain = SecretBytes::new(ciphertext.to_vec());
    for (sector_idx, sector) in plain
        .as_mut_slice()
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        xts.decrypt_sector(sector_idx as u128, sector)?;
    }
    Ok(plain)
}

fn unlock_failed_missing() -> Error {
    Error::Unlock(
        "UNLOCK_FAILED: LUKS volume requires --passphrase-file, --key-file, --passphrase, or NECROFS_PASSPHRASE"
            .into(),
    )
}

fn unlock_failed_bad_key() -> Error {
    Error::Unlock("UNLOCK_FAILED: supplied key did not unlock any active LUKS keyslot".into())
}

// ============================================================================
// LUKS1
// ============================================================================

struct Luks1Keyslot {
    active: bool,
    iterations: u32,
    salt: [u8; 32],
    material_offset_sectors: u32,
    stripes: u32,
}

struct Luks1Header {
    cipher_name: String,
    cipher_mode: String,
    hash_spec: String,
    payload_offset_sectors: u32,
    key_bytes: u32,
    mk_digest: [u8; 20],
    mk_digest_salt: [u8; 32],
    mk_digest_iter: u32,
    uuid: String,
    slots: Vec<Luks1Keyslot>,
}

fn parse_luks1(reader: &BlockReader) -> Result<Luks1Header> {
    if reader.length < LUKS1_HEADER_SIZE as u64 {
        return Err(Error::Invalid("truncated LUKS1 header".into()));
    }
    let mut hdr = [0u8; LUKS1_HEADER_SIZE];
    reader.read_shared(0, &mut hdr)?;
    if hdr.get(0..6) != Some(LUKS_MAGIC.as_slice()) || be16(&hdr, 6) != Some(1) {
        return Err(Error::Invalid(
            "invalid LUKS1 header magic or version".into(),
        ));
    }
    let cipher_name = cstr(&hdr[0x08..0x28]);
    let cipher_mode = cstr(&hdr[0x28..0x48]);
    let hash_spec = cstr(&hdr[0x48..0x68]);
    let payload_offset_sectors = be32(&hdr, 0x68).unwrap_or(0);
    let key_bytes = be32(&hdr, 0x6c).unwrap_or(0);
    let mut mk_digest = [0u8; 20];
    mk_digest.copy_from_slice(&hdr[0x70..0x84]);
    let mut mk_digest_salt = [0u8; 32];
    mk_digest_salt.copy_from_slice(&hdr[0x84..0xa4]);
    let mk_digest_iter = be32(&hdr, 0xa4).unwrap_or(0);
    let uuid = cstr(&hdr[0xa8..0xd0]);

    let mut slots = Vec::with_capacity(8);
    for i in 0..8usize {
        let base = 0xd0 + i * 48;
        let active = be32(&hdr, base) == Some(LUKS1_SLOT_ACTIVE);
        let iterations = be32(&hdr, base + 4).unwrap_or(0);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&hdr[base + 8..base + 40]);
        let material_offset_sectors = be32(&hdr, base + 40).unwrap_or(0);
        let stripes = be32(&hdr, base + 44).unwrap_or(0);
        slots.push(Luks1Keyslot {
            active,
            iterations,
            salt,
            material_offset_sectors,
            stripes,
        });
    }
    Ok(Luks1Header {
        cipher_name,
        cipher_mode,
        hash_spec,
        payload_offset_sectors,
        key_bytes,
        mk_digest,
        mk_digest_salt,
        mk_digest_iter,
        uuid,
        slots,
    })
}

fn open_luks1(reader: BlockReader, unlock: &UnlockOptions) -> Result<LuksVolume> {
    let hdr = parse_luks1(&reader)?;
    let cipher_name = hdr.cipher_name.to_ascii_lowercase();
    let cipher_mode = hdr.cipher_mode.to_ascii_lowercase();
    if cipher_name != "aes" || (cipher_mode != "xts-plain64" && cipher_mode != "xts-plain") {
        return Err(Error::Invalid(format!(
            "LUKS_CIPHER_UNSUPPORTED: unsupported LUKS1 cipher '{}-{}' (supported: aes-xts-plain64)",
            hdr.cipher_name, hdr.cipher_mode
        )));
    }
    if hdr.key_bytes != 32 && hdr.key_bytes != 64 {
        return Err(Error::Invalid(format!(
            "LUKS_CIPHER_UNSUPPORTED: unsupported LUKS1 key size {} bytes (expected 32 or 64 for AES-XTS)",
            hdr.key_bytes
        )));
    }
    let Some(alg) = HashAlg::from_luks_name(&hdr.hash_spec) else {
        return Err(Error::Invalid(format!(
            "LUKS_HASH_UNSUPPORTED: unsupported LUKS1 hash '{}'",
            hdr.hash_spec
        )));
    };
    let payload_offset = u64::from(hdr.payload_offset_sectors)
        .checked_mul(SECTOR_512)
        .ok_or_else(|| Error::Invalid("LUKS1 payload offset overflow".into()))?;
    let payload_size = reader
        .length
        .checked_sub(payload_offset)
        .filter(|&s| s >= SECTOR_512)
        .ok_or_else(|| Error::Invalid("LUKS1 payload lies past end of image".into()))?;
    let payload_size = (payload_size / SECTOR_512) * SECTOR_512;

    let verify_mk = |candidate: &[u8]| -> Result<bool> {
        if candidate.len() != hdr.key_bytes as usize {
            return Ok(false);
        }
        let digest = pbkdf2(
            alg,
            candidate,
            &hdr.mk_digest_salt,
            u64::from(hdr.mk_digest_iter),
            20,
        )?;
        Ok(ct_eq(digest.as_slice(), &hdr.mk_digest))
    };

    let raw_key = unlock.load_key_file()?;
    let passphrase = if raw_key.is_none() {
        unlock.load_passphrase()?
    } else {
        None
    };

    let master_key = if let Some(mk) = raw_key {
        if !verify_mk(mk.as_slice())? {
            return Err(unlock_failed_bad_key());
        }
        mk
    } else if let Some(pass) = passphrase {
        let mut found = None;
        for slot in &hdr.slots {
            if !slot.active || slot.stripes == 0 || slot.iterations == 0 {
                continue;
            }
            let mat_off = u64::from(slot.material_offset_sectors)
                .checked_mul(SECTOR_512)
                .ok_or_else(|| Error::Invalid("LUKS1 keyslot offset overflow".into()))?;
            let mat_len = u64::from(hdr.key_bytes)
                .checked_mul(u64::from(slot.stripes))
                .ok_or_else(|| Error::Invalid("LUKS1 keyslot size overflow".into()))?;
            // On disk LUKS1 rounds key material up to 512-byte sectors.
            let read_len = mat_len.div_ceil(SECTOR_512) * SECTOR_512;
            if read_len > MAX_KEYSLOT_MATERIAL_BYTES
                || mat_off.saturating_add(read_len) > reader.length
            {
                continue;
            }
            let derived = pbkdf2(
                alg,
                pass.as_slice(),
                &slot.salt,
                u64::from(slot.iterations),
                hdr.key_bytes as usize,
            )?;
            let mut cipher_mat = vec![0u8; read_len as usize];
            reader.read_shared(mat_off, &mut cipher_mat)?;
            let plain_mat =
                decrypt_keyslot_raw(derived.as_slice(), &cipher_mat, "aes-xts-plain64")?;
            let candidate = af_merge(
                &plain_mat.as_slice()[..mat_len as usize],
                slot.stripes as usize,
                hdr.key_bytes as usize,
                alg,
            )?;
            if verify_mk(candidate.as_slice())? {
                found = Some(candidate);
                break;
            }
        }
        found.ok_or_else(unlock_failed_bad_key)?
    } else {
        return Err(unlock_failed_missing());
    };

    let xts = XtsKey::new(master_key.as_slice())?;
    Ok(LuksVolume {
        reader,
        version: LuksVersion::V1,
        xts,
        payload_offset,
        payload_size,
        sector_size: SECTOR_512 as usize,
        iv_tweak: 0,
        warnings: Vec::new(),
    })
}

// ============================================================================
// LUKS2
// ============================================================================

struct Luks2Header {
    seqid: u64,
    uuid: String,
    label: String,
    json: Value,
    warnings: Vec<String>,
}

fn parse_luks2_at(
    reader: &BlockReader,
    offset: u64,
    expect_magic: &[u8; 6],
) -> Option<(Luks2Header, bool)> {
    if offset.checked_add(LUKS2_BIN_HEADER_SIZE as u64)? > reader.length {
        return None;
    }
    let mut bin = [0u8; LUKS2_BIN_HEADER_SIZE];
    reader.read_shared(offset, &mut bin).ok()?;
    if bin.get(0..6) != Some(expect_magic.as_slice()) || be16(&bin, 6) != Some(2) {
        return None;
    }
    let hdr_size = be64(&bin, 8)?;
    if hdr_size < (LUKS2_BIN_HEADER_SIZE as u64 + 2)
        || hdr_size > MAX_LUKS2_HEADER_SIZE
        || offset.checked_add(hdr_size)? > reader.length
    {
        return None;
    }
    let seqid = be64(&bin, 0x10)?;
    let label = cstr(&bin[0x18..0x48]);
    let csum_alg_name = cstr(&bin[0x48..0x68]);
    let uuid = cstr(&bin[0xa8..0xd0]);
    let mut stored_csum = [0u8; 64];
    stored_csum.copy_from_slice(&bin[0x1c0..0x200]);

    let mut full = vec![0u8; hdr_size as usize];
    reader.read_shared(offset, &mut full).ok()?;
    let mut zeroed_hdr = full.clone();
    zeroed_hdr[0x1c0..0x200].fill(0);
    let csum_ok = HashAlg::from_luks_name(&csum_alg_name).is_some_and(|alg| {
        let computed = alg.hash(&[&zeroed_hdr]);
        ct_eq(&computed, &stored_csum[..computed.len()])
    });

    let json_raw = &full[LUKS2_BIN_HEADER_SIZE..];
    let json_end = json_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_raw.len());
    let json: Value = serde_json::from_slice(&json_raw[..json_end]).ok()?;
    let mut warnings = Vec::new();
    if !csum_ok {
        warnings.push("LUKS2_HEADER_CHECKSUM_BAD: header checksum verification failed".into());
    }
    Some((
        Luks2Header {
            seqid,
            uuid,
            label,
            json,
            warnings,
        },
        csum_ok,
    ))
}

fn parse_luks2(reader: &BlockReader) -> Result<Luks2Header> {
    let primary = parse_luks2_at(reader, 0, LUKS_MAGIC);
    let backup_off = primary
        .as_ref()
        .and_then(|_| {
            let mut b = [0u8; 16];
            reader.read_shared(0, &mut b).ok()?;
            be64(&b, 8)
        })
        .unwrap_or(16384);
    let backup = parse_luks2_at(reader, backup_off, LUKS2_BACKUP_MAGIC);
    match (primary, backup) {
        (Some((p, true)), Some((b, true))) => {
            if b.seqid > p.seqid {
                Ok(b)
            } else {
                Ok(p)
            }
        }
        (Some((p, true)), _) => Ok(p),
        (_, Some((b, true))) => Ok(b),
        (Some((p, false)), _) => Ok(p),
        (_, Some((b, false))) => Ok(b),
        (None, None) => Err(Error::Invalid("invalid or corrupt LUKS2 header".into())),
    }
}

fn json_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse::<u64>().ok(),
        _ => None,
    }
}

fn verify_luks2_digest(digest_obj: &Value, candidate: &[u8]) -> Result<bool> {
    let dtype = digest_obj.get("type").and_then(Value::as_str).unwrap_or("");
    if dtype != "pbkdf2" {
        return Ok(false);
    }
    let hash_name = digest_obj.get("hash").and_then(Value::as_str).unwrap_or("");
    let Some(alg) = HashAlg::from_luks_name(hash_name) else {
        return Ok(false);
    };
    let iterations = digest_obj.get("iterations").and_then(json_u64).unwrap_or(0);
    if iterations == 0 {
        return Ok(false);
    }
    let salt_b64 = digest_obj.get("salt").and_then(Value::as_str).unwrap_or("");
    let digest_b64 = digest_obj
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let salt = base64_decode(salt_b64)?;
    let expected = base64_decode(digest_b64)?;
    if expected.is_empty() {
        return Ok(false);
    }
    let computed = pbkdf2(alg, candidate, &salt, iterations, expected.len())?;
    Ok(ct_eq(computed.as_slice(), &expected))
}

fn segment_matches_keyslot(
    digests: &serde_json::Map<String, Value>,
    slot_id: &str,
    seg_id: &str,
) -> bool {
    for d in digests.values() {
        let slots = d.get("keyslots").and_then(Value::as_array);
        let segs = d.get("segments").and_then(Value::as_array);
        let has_slot = slots.is_some_and(|a| a.iter().any(|v| v.as_str() == Some(slot_id)));
        let has_seg = segs.is_some_and(|a| a.iter().any(|v| v.as_str() == Some(seg_id)));
        if has_slot && has_seg {
            return true;
        }
    }
    false
}

fn open_luks2(reader: BlockReader, unlock: &UnlockOptions) -> Result<LuksVolume> {
    let hdr = parse_luks2(&reader)?;
    let segments = hdr
        .json
        .get("segments")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Invalid("LUKS2 JSON missing 'segments'".into()))?;
    let digests = hdr
        .json
        .get("digests")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Invalid("LUKS2 JSON missing 'digests'".into()))?;
    let keyslots = hdr
        .json
        .get("keyslots")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Invalid("LUKS2 JSON missing 'keyslots'".into()))?;

    let (seg_id, seg_obj) = segments
        .iter()
        .find(|(_, v)| v.get("type").and_then(Value::as_str) == Some("crypt"))
        .ok_or_else(|| Error::Invalid("LUKS2 JSON contains no 'crypt' segment".into()))?;
    let enc = seg_obj
        .get("encryption")
        .and_then(Value::as_str)
        .unwrap_or("");
    let enc_lc = enc.to_ascii_lowercase();
    if enc_lc != "aes-xts-plain64" && enc_lc != "aes-xts-plain" {
        return Err(Error::Invalid(format!(
            "LUKS_CIPHER_UNSUPPORTED: unsupported LUKS2 segment cipher '{enc}' (supported: aes-xts-plain64)"
        )));
    }
    let sector_size = seg_obj.get("sector_size").and_then(json_u64).unwrap_or(512) as usize;
    if sector_size != 512 && sector_size != 4096 {
        return Err(Error::Invalid(format!(
            "unsupported LUKS2 sector_size {sector_size} (expected 512 or 4096)"
        )));
    }
    let iv_tweak = seg_obj.get("iv_tweak").and_then(json_u64).unwrap_or(0) as u128;
    let payload_offset = seg_obj
        .get("offset")
        .and_then(json_u64)
        .ok_or_else(|| Error::Invalid("LUKS2 segment missing numeric 'offset'".into()))?;
    let raw_avail = reader
        .length
        .checked_sub(payload_offset)
        .ok_or_else(|| Error::Invalid("LUKS2 segment offset past end of image".into()))?;
    let payload_size = match seg_obj.get("size") {
        Some(Value::String(s)) if s == "dynamic" => raw_avail,
        Some(v) => json_u64(v).unwrap_or(raw_avail).min(raw_avail),
        None => raw_avail,
    };
    let payload_size = (payload_size / sector_size as u64) * sector_size as u64;
    if payload_size == 0 {
        return Err(Error::Invalid(
            "LUKS2 crypt segment has zero usable bytes".into(),
        ));
    }

    let raw_key = unlock.load_key_file()?;
    let passphrase = if raw_key.is_none() {
        unlock.load_passphrase()?
    } else {
        None
    };

    let master_key = if let Some(mk) = raw_key {
        let mut ok = false;
        for d in digests.values() {
            let has_seg = d
                .get("segments")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(seg_id.as_str())));
            if has_seg && verify_luks2_digest(d, mk.as_slice())? {
                ok = true;
                break;
            }
        }
        if !ok || (mk.len() != 32 && mk.len() != 64) {
            return Err(unlock_failed_bad_key());
        }
        mk
    } else if let Some(pass) = passphrase {
        let mut found = None;
        for (slot_id, slot_obj) in keyslots {
            if slot_obj.get("type").and_then(Value::as_str) != Some("luks2") {
                continue;
            }
            if !segment_matches_keyslot(digests, slot_id, seg_id) {
                continue;
            }
            let key_size = slot_obj.get("key_size").and_then(json_u64).unwrap_or(0) as usize;
            if key_size != 32 && key_size != 64 {
                continue;
            }
            let Some(area) = slot_obj.get("area").and_then(Value::as_object) else {
                continue;
            };
            if area.get("type").and_then(Value::as_str) != Some("raw") {
                continue;
            }
            let area_off = area.get("offset").and_then(json_u64).unwrap_or(0);
            let area_size = area.get("size").and_then(json_u64).unwrap_or(0);
            let area_enc = area.get("encryption").and_then(Value::as_str).unwrap_or("");
            let area_key_size = area.get("key_size").and_then(json_u64).unwrap_or(0) as usize;
            if area_size == 0
                || area_size > MAX_KEYSLOT_MATERIAL_BYTES
                || area_off.saturating_add(area_size) > reader.length
            {
                continue;
            }
            let Some(af) = slot_obj.get("af").and_then(Value::as_object) else {
                continue;
            };
            if af.get("type").and_then(Value::as_str) != Some("luks1") {
                continue;
            }
            let stripes = af.get("stripes").and_then(json_u64).unwrap_or(0) as usize;
            let Some(af_hash) = af
                .get("hash")
                .and_then(Value::as_str)
                .and_then(HashAlg::from_luks_name)
            else {
                continue;
            };
            let mat_len = match key_size.checked_mul(stripes) {
                Some(n) if n > 0 && (n as u64) <= area_size => n,
                _ => continue,
            };
            let Some(kdf) = slot_obj.get("kdf").and_then(Value::as_object) else {
                continue;
            };
            let kdf_type = kdf.get("type").and_then(Value::as_str).unwrap_or("");
            let salt_b64 = kdf.get("salt").and_then(Value::as_str).unwrap_or("");
            let salt = base64_decode(salt_b64)?;
            let derived = match kdf_type {
                "pbkdf2" => {
                    let Some(alg) = kdf
                        .get("hash")
                        .and_then(Value::as_str)
                        .and_then(HashAlg::from_luks_name)
                    else {
                        continue;
                    };
                    let iters = kdf.get("iterations").and_then(json_u64).unwrap_or(0);
                    pbkdf2(alg, pass.as_slice(), &salt, iters, area_key_size)?
                }
                "argon2id" | "argon2i" => {
                    let variant = if kdf_type == "argon2id" {
                        Argon2Variant::Argon2id
                    } else {
                        Argon2Variant::Argon2i
                    };
                    let time = kdf.get("time").and_then(json_u64).unwrap_or(0) as u32;
                    let memory = kdf.get("memory").and_then(json_u64).unwrap_or(0) as u32;
                    let cpus = kdf.get("cpus").and_then(json_u64).unwrap_or(1) as u32;
                    argon2(
                        variant,
                        pass.as_slice(),
                        &salt,
                        &[],
                        &[],
                        memory,
                        time,
                        cpus,
                        area_key_size,
                    )?
                }
                _ => continue,
            };
            let mut cipher_mat = vec![0u8; area_size as usize];
            reader.read_shared(area_off, &mut cipher_mat)?;
            let plain_mat = decrypt_keyslot_raw(derived.as_slice(), &cipher_mat, area_enc)?;
            let candidate = af_merge(&plain_mat.as_slice()[..mat_len], stripes, key_size, af_hash)?;
            for d in digests.values() {
                let has_slot = d
                    .get("keyslots")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(slot_id.as_str())));
                if has_slot && verify_luks2_digest(d, candidate.as_slice())? {
                    found = Some(candidate);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        found.ok_or_else(unlock_failed_bad_key)?
    } else {
        return Err(unlock_failed_missing());
    };

    let xts = XtsKey::new(master_key.as_slice())?;
    Ok(LuksVolume {
        reader,
        version: LuksVersion::V2,
        xts,
        payload_offset,
        payload_size,
        sector_size,
        iv_tweak,
        warnings: hdr.warnings,
    })
}

/// Unlock a LUKS1 or LUKS2 volume using the user-supplied passphrase or raw master key.
pub(crate) fn open(reader: BlockReader, unlock: &UnlockOptions) -> Result<LuksVolume> {
    match probe(&reader) {
        Some(LuksVersion::V1) => open_luks1(reader, unlock),
        Some(LuksVersion::V2) => open_luks2(reader, unlock),
        None => Err(Error::Invalid("source is not a LUKS volume".into())),
    }
}

/// Produce non-secret JSON metadata describing a LUKS1/LUKS2 volume for `devices --source`.
pub(crate) fn describe(reader: &BlockReader) -> Option<Value> {
    match probe(reader)? {
        LuksVersion::V1 => {
            let hdr = parse_luks1(reader).ok()?;
            let active_slots = hdr.slots.iter().filter(|s| s.active).count();
            Some(json!({
                "kind": "luks1",
                "version": 1,
                "uuid": hdr.uuid,
                "cipher": format!("{}-{}", hdr.cipher_name, hdr.cipher_mode),
                "hash": hdr.hash_spec,
                "key_bytes": hdr.key_bytes,
                "active_keyslots": active_slots,
                "payload_offset_bytes": u64::from(hdr.payload_offset_sectors) * SECTOR_512,
            }))
        }
        LuksVersion::V2 => {
            let hdr = parse_luks2(reader).ok()?;
            let mut kdfs = Vec::new();
            let mut active = 0usize;
            if let Some(ks) = hdr.json.get("keyslots").and_then(Value::as_object) {
                for v in ks.values() {
                    if v.get("type").and_then(Value::as_str) == Some("luks2") {
                        active += 1;
                        if let Some(k) = v
                            .get("kdf")
                            .and_then(|k| k.get("type"))
                            .and_then(Value::as_str)
                            && !kdfs.contains(&k)
                        {
                            kdfs.push(k);
                        }
                    }
                }
            }
            let cipher = hdr
                .json
                .get("segments")
                .and_then(Value::as_object)
                .and_then(|m| m.values().next())
                .and_then(|s| s.get("encryption"))
                .and_then(Value::as_str);
            Some(json!({
                "kind": "luks2",
                "version": 2,
                "uuid": hdr.uuid,
                "label": hdr.label,
                "seqid": hdr.seqid,
                "cipher": cipher,
                "kdfs": kdfs,
                "active_keyslots": active,
                "warnings": hdr.warnings,
            }))
        }
    }
}
