//! Byte offsets of FAT12, FAT16, FAT32 and exFAT structures. All values are little endian.
//!
//! FAT: Microsoft "FAT: General Overview of On-Disk Format" version 1.03 (fatgen103),
//! sections 3 (boot sector and BPB), 4 (FAT type and cluster count), 5 (FSInfo),
//! 6 (directory entries) and 7 (long names).
//! exFAT: Microsoft "exFAT file system specification", sections 3.1 (main boot sector),
//! 3.4 (boot checksum), 4 (FAT), 6 (directory entries), 7.2 (up-case table),
//! 7.4 (file entry), 7.6 (stream extension) and 7.7 (file name entry).
//! See docs/ONDISK.md for the table with the evidence for each row.

/// Boot sector signature 55 AA at byte 510 of the first sector (both formats).
pub const SIGNATURE: usize = 510;

// FAT BIOS parameter block (fatgen103 section 3.1 and 3.3).
pub const JUMP: usize = 0;
pub const BYTES_PER_SECTOR: usize = 11; // u16
pub const SECTORS_PER_CLUSTER: usize = 13; // u8
pub const RESERVED_SECTORS: usize = 14; // u16
pub const NUMBER_OF_FATS: usize = 16; // u8
pub const ROOT_ENTRIES: usize = 17; // u16
pub const TOTAL_SECTORS_16: usize = 19; // u16
pub const MEDIA: usize = 21; // u8
pub const FAT_SIZE_16: usize = 22; // u16
pub const TOTAL_SECTORS_32: usize = 32; // u32
pub const VOLUME_ID_16: usize = 39; // u32
pub const VOLUME_LABEL_16: usize = 43; // 11 bytes
pub const BOOT_SIGNATURE_16: usize = 38; // u8, 0x29 when the next three fields exist
// FAT32 only (fatgen103 section 3.3).
pub const FAT_SIZE_32: usize = 36; // u32
pub const EXT_FLAGS: usize = 40; // u16: bit 7 set = only one FAT is active, bits 0-3 name it
pub const ROOT_CLUSTER: usize = 44; // u32
pub const FS_INFO: usize = 48; // u16
pub const BACKUP_BOOT: usize = 50; // u16
pub const BOOT_SIGNATURE_32: usize = 66; // u8
pub const VOLUME_ID_32: usize = 67; // u32
pub const VOLUME_LABEL_32: usize = 71; // 11 bytes

// FSInfo sector (fatgen103 section 5).
pub const FSINFO_LEAD: usize = 0; // u32 0x41615252
pub const FSINFO_STRUCT: usize = 484; // u32 0x61417272
pub const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
pub const FSINFO_STRUCT_SIG: u32 = 0x6141_7272;

// FAT directory entry, 32 bytes (fatgen103 section 6).
pub const DIR_ENTRY: usize = 32;
pub const DIR_NAME: usize = 0; // 11 bytes
pub const DIR_ATTR: usize = 11;
pub const DIR_CREATE_TIME: usize = 14; // u16
pub const DIR_CREATE_DATE: usize = 16; // u16
pub const DIR_ACCESS_DATE: usize = 18; // u16 (date only; time is 00:00)
pub const DIR_CLUSTER_HI: usize = 20; // u16, FAT32 only
pub const DIR_WRITE_TIME: usize = 22; // u16
pub const DIR_WRITE_DATE: usize = 24; // u16
pub const DIR_CLUSTER_LO: usize = 26; // u16
pub const DIR_SIZE: usize = 28; // u32
/// First name byte of a free entry; the entry was used before (deleted).
pub const DIR_DELETED: u8 = 0xe5;
/// First name byte standing for a real 0xE5 character (Kanji lead byte).
pub const DIR_KANJI_E5: u8 = 0x05;
pub const ATTR_VOLUME_ID: u8 = 0x08;
pub const ATTR_DIRECTORY: u8 = 0x10;
/// Read-only, hidden, system and volume ID together mark a long-name entry.
pub const ATTR_LONG_NAME: u8 = 0x0f;
pub const ATTR_LONG_NAME_MASK: u8 = 0x3f;

// Long-name entry (fatgen103 section 7).
pub const LFN_NAME1: usize = 1; // 5 UCS-2 characters
pub const LFN_TYPE: usize = 12;
pub const LFN_CHECKSUM: usize = 13;
pub const LFN_NAME2: usize = 14; // 6 characters
pub const LFN_CLUSTER: usize = 26; // u16, always zero
pub const LFN_NAME3: usize = 28; // 2 characters
pub const LFN_LAST: u8 = 0x40;

// FAT entry values (fatgen103 section 4).
pub const FAT12_BAD: u32 = 0xff7;
pub const FAT16_BAD: u32 = 0xfff7;
pub const FAT32_BAD: u32 = 0x0fff_fff7;
pub const FAT32_MASK: u32 = 0x0fff_ffff;
/// exFAT FAT entries: 0xFFFFFFF7 marks a bad cluster, 0xFFFFFFFF the end of a chain.
pub const EXFAT_BAD: u32 = 0xffff_fff7;

// exFAT main boot sector (exFAT specification section 3.1).
pub const EXFAT_NAME: usize = 3; // "EXFAT   "
pub const EXFAT_MUST_BE_ZERO: usize = 11; // 53 bytes
pub const EXFAT_VOLUME_LENGTH: usize = 72; // u64, sectors
pub const EXFAT_FAT_OFFSET: usize = 80; // u32, sectors
pub const EXFAT_FAT_LENGTH: usize = 84; // u32, sectors
pub const EXFAT_HEAP_OFFSET: usize = 88; // u32, sectors
pub const EXFAT_CLUSTER_COUNT: usize = 92; // u32
pub const EXFAT_ROOT_CLUSTER: usize = 96; // u32
pub const EXFAT_SERIAL: usize = 100; // u32
pub const EXFAT_VOLUME_FLAGS: usize = 106; // u16: bit 0 active FAT, bit 1 dirty
pub const EXFAT_SECTOR_SHIFT: usize = 108; // u8, 9..=12
pub const EXFAT_CLUSTER_SHIFT: usize = 109; // u8, sector shift + this <= 25
pub const EXFAT_NUMBER_OF_FATS: usize = 110; // u8, 1 or 2
pub const EXFAT_PERCENT_IN_USE: usize = 112; // u8
/// Sectors 0..=10 of a boot region are summed; sector 11 repeats the u32 sum.
pub const EXFAT_CHECKSUMMED_SECTORS: u64 = 11;
/// The backup boot region starts 12 sectors after the main one.
pub const EXFAT_BACKUP_REGION: u64 = 12;

// exFAT directory entries (exFAT specification section 6 and 7).
pub const EX_TYPE: usize = 0;
pub const EX_IN_USE: u8 = 0x80;
pub const EX_BITMAP: u8 = 0x81;
pub const EX_UPCASE: u8 = 0x82;
pub const EX_LABEL: u8 = 0x83;
pub const EX_FILE: u8 = 0x85;
pub const EX_STREAM: u8 = 0xc0;
pub const EX_NAME: u8 = 0xc1;
// File entry.
pub const EX_SECONDARY_COUNT: usize = 1;
pub const EX_SET_CHECKSUM: usize = 2; // u16
pub const EX_ATTRIBUTES: usize = 4; // u16, 0x10 directory
pub const EX_CREATED: usize = 8; // u32 timestamp
pub const EX_MODIFIED: usize = 12; // u32 timestamp
pub const EX_ACCESSED: usize = 16; // u32 timestamp
pub const EX_CREATED_10MS: usize = 20;
pub const EX_MODIFIED_10MS: usize = 21;
pub const EX_CREATED_UTC: usize = 22;
pub const EX_MODIFIED_UTC: usize = 23;
pub const EX_ACCESSED_UTC: usize = 24;
// Stream extension entry.
pub const EX_FLAGS: usize = 1; // bit 0 allocation possible, bit 1 NoFatChain
pub const EX_NAME_LENGTH: usize = 3;
pub const EX_NAME_HASH: usize = 4; // u16
pub const EX_VALID_LENGTH: usize = 8; // u64
pub const EX_FIRST_CLUSTER: usize = 20; // u32, also in bitmap and up-case entries
pub const EX_DATA_LENGTH: usize = 24; // u64, also in bitmap and up-case entries
pub const EX_NO_FAT_CHAIN: u8 = 0x02;
// File name entry: 15 UTF-16 code units from byte 2.
pub const EX_NAME_CHARS: usize = 2;
pub const EX_NAME_PER_ENTRY: usize = 15;
// Volume label entry.
pub const EX_LABEL_LENGTH: usize = 1;
pub const EX_LABEL_CHARS: usize = 2;
// Up-case table entry.
pub const EX_UPCASE_CHECKSUM: usize = 4; // u32
