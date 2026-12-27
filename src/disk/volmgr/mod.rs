//! Read-only volume managers and user-supplied-key decryption layers.
//!
//! Layers are stacked transparently inside [`BlockReader`](crate::safety::reader::BlockReader)
//! so `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, `check` (read-only),
//! and `image create` operate directly on decrypted/assembled volumes without mounting or OS
//! drivers. Mutating commands refuse to write through a volume layer.
//!
//! Security rules:
//! - Strictly read-only, user-supplied key/passphrase/recovery-password only (no brute-force).
//! - Secrets are redacted from `Debug`, cleared on drop, and never logged or echoed in errors.

pub(crate) mod bitlocker;
pub(crate) mod crypto;
pub(crate) mod luks;
pub(crate) mod lvm2;
pub(crate) mod mdadm;

use crate::{
    error::{Error, Result},
    safety::{guard::Source, reader::BlockReader},
};
use serde_json::Value;
use std::{
    fmt, fs,
    path::{Path, PathBuf},
};

/// Maximum stacking depth to prevent malformed recursive metadata loops.
const MAX_LAYER_DEPTH: usize = 8;
/// Maximum credential file size accepted to avoid reading huge unintended files.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Wrapper for secret CLI strings that redacts `Debug` and zeroizes on drop.
#[derive(Clone, Default)]
pub struct SecretString(crypto::SecretBytes);

impl SecretString {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(crypto::SecretBytes::new(s.into_bytes()))
    }
}

impl std::str::FromStr for SecretString {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(Self(crypto::SecretBytes::new(s.as_bytes().to_vec())))
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Optional volume-manager and user-supplied unlock parameters.
///
/// Secrets passed via CLI flags or environment variables (`NECROFS_PASSPHRASE`,
/// `NECROFS_RECOVERY_KEY`) are never echoed in logs, JSON reports, or error messages.
#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct UnlockOptions {
    /// Open this LVM2 logical volume (`VG/LV` or `LV`) from an LVM2 physical volume.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "NAME", hide_short_help = true)
    )]
    pub lv: Option<String>,
    /// Additional LVM2 physical volume or Linux mdadm RAID member image/device (repeatable).
    #[cfg_attr(
        feature = "cli",
        arg(long = "member", value_name = "PATH", hide_short_help = true)
    )]
    pub members: Vec<PathBuf>,
    /// Read a LUKS1/LUKS2 passphrase from this file (strips one trailing newline).
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "FILE", hide_short_help = true)
    )]
    pub passphrase_file: Option<PathBuf>,
    /// Read a raw LUKS master key from this file (exact bytes, no stripping).
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "FILE", hide_short_help = true)
    )]
    pub key_file: Option<PathBuf>,
    /// Read a BitLocker 48-digit recovery password from this file (strips one trailing newline).
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "FILE", hide_short_help = true)
    )]
    pub recovery_key_file: Option<PathBuf>,
    /// Optional LUKS1/LUKS2 passphrase (prefer --passphrase-file or NECROFS_PASSPHRASE). Never echoed.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "PASS", hide_short_help = true)
    )]
    pub passphrase: Option<SecretString>,
    /// Optional BitLocker 48-digit recovery password (prefer --recovery-key-file or NECROFS_RECOVERY_KEY). Never echoed.
    #[cfg_attr(feature = "cli", arg(long, value_name = "KEY", hide_short_help = true))]
    pub recovery_key: Option<SecretString>,
}

impl fmt::Debug for UnlockOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockOptions")
            .field("lv", &self.lv)
            .field("members", &self.members)
            .field("passphrase_file", &self.passphrase_file)
            .field("key_file", &self.key_file)
            .field("recovery_key_file", &self.recovery_key_file)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "recovery_key",
                &self.recovery_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl UnlockOptions {
    /// True when any volume-manager or unlock option was explicitly supplied on the CLI.
    pub fn is_set(&self) -> bool {
        self.lv.is_some()
            || !self.members.is_empty()
            || self.passphrase_file.is_some()
            || self.key_file.is_some()
            || self.recovery_key_file.is_some()
            || self.passphrase.is_some()
            || self.recovery_key.is_some()
    }

    /// Append only non-secret command-line flags suitable for `plan` suggestions.
    /// Raw `--passphrase` and `--recovery-key` values are NEVER emitted.
    pub fn safe_args(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(lv) = &self.lv {
            out.extend(["--lv".to_owned(), lv.clone()]);
        }
        for member in &self.members {
            out.extend(["--member".to_owned(), member.to_string_lossy().into_owned()]);
        }
        if let Some(p) = &self.passphrase_file {
            out.extend([
                "--passphrase-file".to_owned(),
                p.to_string_lossy().into_owned(),
            ]);
        }
        if let Some(p) = &self.key_file {
            out.extend(["--key-file".to_owned(), p.to_string_lossy().into_owned()]);
        }
        if let Some(p) = &self.recovery_key_file {
            out.extend([
                "--recovery-key-file".to_owned(),
                p.to_string_lossy().into_owned(),
            ]);
        }
        out
    }

    /// Load a user-supplied LUKS passphrase without echoing it.
    pub(crate) fn load_passphrase(&self) -> Result<Option<crypto::SecretBytes>> {
        if let Some(path) = &self.passphrase_file {
            return Ok(Some(read_secret_text_file(path, "passphrase")?));
        }
        if let Some(pass) = &self.passphrase {
            return Ok(Some(crypto::SecretBytes::new(pass.as_bytes().to_vec())));
        }
        if let Ok(env_val) = std::env::var("NECROFS_PASSPHRASE")
            && !env_val.is_empty()
        {
            return Ok(Some(crypto::SecretBytes::new(env_val.into_bytes())));
        }
        Ok(None)
    }

    /// Load a user-supplied raw master key file (exact bytes, no newline stripping).
    pub(crate) fn load_key_file(&self) -> Result<Option<crypto::SecretBytes>> {
        let Some(path) = &self.key_file else {
            return Ok(None);
        };
        let meta = fs::metadata(path)
            .map_err(|_| Error::Unlock("UNLOCK_FAILED: could not access --key-file".into()))?;
        if !meta.is_file() || meta.len() > MAX_SECRET_FILE_BYTES {
            return Err(Error::Unlock(
                "UNLOCK_FAILED: --key-file must be a small regular file".into(),
            ));
        }
        let bytes = fs::read(path)
            .map_err(|_| Error::Unlock("UNLOCK_FAILED: could not read --key-file".into()))?;
        Ok(Some(crypto::SecretBytes::new(bytes)))
    }

    /// Load a user-supplied BitLocker 48-digit recovery password without echoing it.
    pub(crate) fn load_recovery_key(&self) -> Result<Option<crypto::SecretBytes>> {
        if let Some(path) = &self.recovery_key_file {
            return Ok(Some(read_secret_text_file(path, "recovery key")?));
        }
        if let Some(key) = &self.recovery_key {
            return Ok(Some(crypto::SecretBytes::new(key.as_bytes().to_vec())));
        }
        if let Ok(env_val) = std::env::var("NECROFS_RECOVERY_KEY")
            && !env_val.is_empty()
        {
            return Ok(Some(crypto::SecretBytes::new(env_val.into_bytes())));
        }
        Ok(None)
    }
}

fn read_secret_text_file(path: &Path, label: &str) -> Result<crypto::SecretBytes> {
    let meta = fs::metadata(path)
        .map_err(|_| Error::Unlock(format!("UNLOCK_FAILED: could not access {label} file")))?;
    if !meta.is_file() || meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(Error::Unlock(format!(
            "UNLOCK_FAILED: {label} file must be a regular file under {MAX_SECRET_FILE_BYTES} bytes"
        )));
    }
    let mut bytes = fs::read(path)
        .map_err(|_| Error::Unlock(format!("UNLOCK_FAILED: could not read {label} file")))?;
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
    Ok(crypto::SecretBytes::new(bytes))
}

/// Open an additional member path strictly read-only via [`Source`] + [`BlockReader`].
pub(crate) fn open_member_reader(path: &Path) -> Result<(Source, BlockReader)> {
    let source = Source::resolve(path)?;
    let reader = BlockReader::open(&source.path, source.local_metadata()?)?;
    Ok((source, reader))
}

/// Active read-only volume assembly or decryption layer attached to a [`BlockReader`].
pub(crate) enum VolumeLayer {
    Lvm(lvm2::LvmVolume),
    Mdadm(mdadm::MdadmArray),
    Luks(luks::LuksVolume),
    BitLocker(bitlocker::BitLockerVolume),
}

impl VolumeLayer {
    pub(crate) fn format(&self) -> &'static str {
        match self {
            Self::Lvm(v) => v.format(),
            Self::Mdadm(v) => v.format(),
            Self::Luks(v) => v.format(),
            Self::BitLocker(v) => v.format(),
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        match self {
            Self::Lvm(v) => v.virtual_size(),
            Self::Mdadm(v) => v.virtual_size(),
            Self::Luks(v) => v.virtual_size(),
            Self::BitLocker(v) => v.virtual_size(),
        }
    }

    pub(crate) fn warnings(&self) -> &[String] {
        match self {
            Self::Lvm(v) => v.warnings(),
            Self::Mdadm(v) => v.warnings(),
            Self::Luks(v) => v.warnings(),
            Self::BitLocker(v) => v.warnings(),
        }
    }

    pub(crate) fn primary_reader(&self) -> &BlockReader {
        match self {
            Self::Lvm(v) => v.primary_reader(),
            Self::Mdadm(v) => v.primary_reader(),
            Self::Luks(v) => v.primary_reader(),
            Self::BitLocker(v) => v.primary_reader(),
        }
    }

    pub(crate) fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("volume read offset overflow".into()))?;
        if end > self.virtual_size() {
            return Err(Error::Invalid("volume read beyond virtual size".into()));
        }
        if out.is_empty() {
            return Ok(());
        }
        match self {
            Self::Lvm(v) => v.read_at(offset, out),
            Self::Mdadm(v) => v.read_at(offset, out),
            Self::Luks(v) => v.read_at(offset, out),
            Self::BitLocker(v) => v.read_at(offset, out),
        }
    }
}

/// Inspect `reader` and transparently wrap any detected mdadm RAID, LVM2, LUKS1/LUKS2,
/// or BitLocker volume layers (supports stacking, e.g., `mdadm -> LUKS -> Ext4`).
pub(crate) fn try_open_layers(
    mut reader: BlockReader,
    unlock: &UnlockOptions,
) -> Result<BlockReader> {
    let mut members_opened: Option<Vec<BlockReader>> = None;
    for _depth in 0..MAX_LAYER_DEPTH {
        if mdadm::probe(&reader).is_some() {
            let extras = load_members(&mut members_opened, unlock)?;
            let array = mdadm::open(reader, extras)?;
            reader = BlockReader::from_layer(VolumeLayer::Mdadm(array));
            continue;
        }
        if lvm2::probe(&reader).is_some() {
            let extras = load_members(&mut members_opened, unlock)?;
            let vol = lvm2::open(reader, extras, unlock.lv.as_deref())?;
            reader = BlockReader::from_layer(VolumeLayer::Lvm(vol));
            continue;
        }
        if luks::probe(&reader).is_some() {
            let vol = luks::open(reader, unlock)?;
            reader = BlockReader::from_layer(VolumeLayer::Luks(vol));
            continue;
        }
        if bitlocker::probe(&reader).is_some() {
            let vol = bitlocker::open(reader, unlock)?;
            reader = BlockReader::from_layer(VolumeLayer::BitLocker(vol));
            continue;
        }
        return Ok(reader);
    }
    Err(Error::ResourceLimit(
        "volume/encryption layer stacking depth exceeded safety limit",
    ))
}

fn load_members(
    cache: &mut Option<Vec<BlockReader>>,
    unlock: &UnlockOptions,
) -> Result<Vec<BlockReader>> {
    if let Some(existing) = cache.take() {
        return Ok(existing);
    }
    let mut out = Vec::with_capacity(unlock.members.len());
    for path in &unlock.members {
        let (_src, r) = open_member_reader(path)?;
        out.push(r);
    }
    Ok(out)
}

/// Inspect a raw region for `devices --source` reporting without requiring keys.
pub(crate) fn describe_region(reader: &BlockReader, members: &[BlockReader]) -> Option<Value> {
    if let Some(info) = lvm2::describe(reader, members) {
        return Some(info);
    }
    if let Some(info) = mdadm::describe(reader) {
        return Some(info);
    }
    if let Some(info) = luks::describe(reader) {
        return Some(info);
    }
    if let Some(info) = bitlocker::describe(reader) {
        return Some(info);
    }
    None
}
