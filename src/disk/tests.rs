//! Whole-disk images are built here byte by byte. No device, mount or external tool is used.
use super::*;
use crate::fs_ext::layout as ext;

struct Mem(Vec<u8>);
impl ReadAt for Mem {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset).unwrap();
        let bytes = self
            .0
            .get(start..start + out.len())
            .ok_or_else(|| Error::Invalid("read beyond the test image".into()))?;
        out.copy_from_slice(bytes);
        Ok(())
    }
}

const MIB: usize = 1 << 20;
const BLOCK: usize = 1024;
const PER_GROUP: usize = 256;

#[derive(Clone, Copy)]
struct Fs {
    groups: usize,
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    uuid: u8,
    label: &'static str,
}

const EXT4: Fs = Fs {
    groups: 4,
    compat: 0x4,
    incompat: 0x2 | 0x40 | 0x200,
    ro_compat: 0x1 | 0x400,
    uuid: 0xa1,
    label: "data",
};
const EXT3: Fs = Fs {
    compat: 0x4,
    incompat: 0x2,
    ro_compat: 0x1,
    uuid: 0xb2,
    label: "",
    ..EXT4
};
const EXT2: Fs = Fs {
    compat: 0,
    uuid: 0xc3,
    ..EXT3
};

fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

fn superblock(fs: Fs, group: u16) -> Vec<u8> {
    let mut b = vec![0u8; 1024];
    let blocks = (fs.groups * PER_GROUP + 1) as u32;
    put(&mut b, ext::INODES, &(fs.groups as u32 * 16).to_le_bytes());
    put(&mut b, ext::BLOCKS_LO, &blocks.to_le_bytes());
    put(&mut b, ext::FIRST_DATA, &1u32.to_le_bytes());
    put(
        &mut b,
        ext::BLOCKS_PER_GROUP,
        &(PER_GROUP as u32).to_le_bytes(),
    );
    put(&mut b, ext::INODES_PER_GROUP, &16u32.to_le_bytes());
    put(&mut b, ext::MAGIC, &0xef53u16.to_le_bytes());
    put(&mut b, ext::STATE, &1u16.to_le_bytes());
    put(&mut b, ext::ERRORS, &1u16.to_le_bytes());
    put(&mut b, ext::REVISION, &1u32.to_le_bytes());
    put(&mut b, ext::BLOCK_GROUP_NR, &group.to_le_bytes());
    put(&mut b, ext::COMPAT, &fs.compat.to_le_bytes());
    put(&mut b, ext::INCOMPAT, &fs.incompat.to_le_bytes());
    put(&mut b, ext::RO_COMPAT, &fs.ro_compat.to_le_bytes());
    put(&mut b, ext::UUID, &[fs.uuid; 16]);
    put(&mut b, ext::VOLUME_NAME, fs.label.as_bytes());
    b
}

fn fs_bytes(fs: Fs) -> usize {
    (fs.groups * PER_GROUP + 1) * BLOCK
}

/// Write the primary superblock and the backups of groups 1 and 3, as mke2fs places them.
fn format(image: &mut [u8], start: usize, fs: Fs) {
    put(image, start + 1024, &superblock(fs, 0));
    for group in [1usize, 3] {
        if group < fs.groups {
            let at = start + (1 + group * PER_GROUP) * BLOCK;
            put(image, at, &superblock(fs, group as u16));
        }
    }
}

fn mbr_entry(image: &mut [u8], sector_at: usize, slot: usize, kind: u8, start: u32, count: u32) {
    let at = sector_at + 446 + slot * 16;
    image[at + 4] = kind;
    put(image, at + 8, &start.to_le_bytes());
    put(image, at + 12, &count.to_le_bytes());
    put(image, sector_at + 510, &[0x55, 0xaa]);
}

struct GptPart {
    first: u64,
    last: u64,
    name: &'static str,
}

fn gpt_header(
    sector: usize,
    my: u64,
    other: u64,
    entries_lba: u64,
    table: &[u8],
    last: u64,
) -> Vec<u8> {
    let mut h = vec![0u8; sector];
    put(&mut h, 0, b"EFI PART");
    put(&mut h, 8, &0x0001_0000u32.to_le_bytes());
    put(&mut h, 12, &92u32.to_le_bytes());
    put(&mut h, 24, &my.to_le_bytes());
    put(&mut h, 32, &other.to_le_bytes());
    put(&mut h, 40, &34u64.to_le_bytes());
    put(&mut h, 48, &last.to_le_bytes());
    put(&mut h, 72, &entries_lba.to_le_bytes());
    put(&mut h, 80, &((table.len() / 128) as u32).to_le_bytes());
    put(&mut h, 84, &128u32.to_le_bytes());
    put(&mut h, 88, &crc32(table).to_le_bytes());
    let crc = crc32(&h[..92]);
    put(&mut h, 16, &crc.to_le_bytes());
    h
}

/// Write a protective MBR, the primary GPT and its backup copy.
fn gpt(image: &mut [u8], sector: usize, parts: &[GptPart]) {
    let sectors = (image.len() / sector) as u64;
    let mut table = vec![0u8; 128 * 128];
    for (i, part) in parts.iter().enumerate() {
        let at = i * 128;
        put(&mut table, at, &[0x0f; 16]);
        put(&mut table, at + 16, &[i as u8 + 1; 16]);
        put(&mut table, at + 32, &part.first.to_le_bytes());
        put(&mut table, at + 40, &part.last.to_le_bytes());
        for (k, unit) in part.name.encode_utf16().enumerate() {
            put(&mut table, at + 56 + 2 * k, &unit.to_le_bytes());
        }
    }
    let table_sectors = table.len().div_ceil(sector) as u64;
    let backup_table = sectors - 1 - table_sectors;
    mbr_entry(image, 0, 0, 0xee, 1, u32::try_from(sectors - 1).unwrap());
    let primary = gpt_header(sector, 1, sectors - 1, 2, &table, backup_table - 1);
    put(image, sector, &primary);
    put(image, 2 * sector, &table);
    let backup = gpt_header(
        sector,
        sectors - 1,
        1,
        backup_table,
        &table,
        backup_table - 1,
    );
    put(image, backup_table as usize * sector, &table);
    put(image, (sectors as usize - 1) * sector, &backup);
}

fn read(image: Vec<u8>) -> Layout {
    layout(&Mem(image), &Options::default(), &mut |_, _| Ok(())).unwrap()
}

fn noted(layout: &Layout, code: &str) -> bool {
    layout
        .notes
        .iter()
        .any(|n| n.split_whitespace().next() == Some(code))
}

fn summary(layout: &Layout) -> Vec<(Origin, u64, FsKind)> {
    layout
        .regions
        .iter()
        .map(|r| (r.origin, r.start, r.fs))
        .collect()
}

#[test]
fn crc32_matches_the_standard_check_value() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn mbr_lists_primary_and_logical_partitions_by_content() {
    let mut image = vec![0u8; 8 * MIB];
    mbr_entry(&mut image, 0, 0, 0x83, 2048, 2048);
    mbr_entry(&mut image, 0, 1, 0x05, 4096, 8192);
    // First extended record: one logical partition and a link to the next record.
    mbr_entry(&mut image, 4096 * 512, 0, 0x83, 64, 2048);
    mbr_entry(&mut image, 4096 * 512, 1, 0x05, 4096, 4096);
    mbr_entry(&mut image, 8192 * 512, 0, 0x83, 64, 2048);
    format(&mut image, 2048 * 512, EXT4);
    format(&mut image, (4096 + 64) * 512, EXT3);
    let layout = read(image);
    assert_eq!(layout.table, TableKind::Mbr);
    assert_eq!(layout.sector_size, 512);
    assert_eq!(
        summary(&layout),
        [
            (Origin::Mbr(1), 2048 * 512, FsKind::Ext4),
            (Origin::Mbr(5), (4096 + 64) * 512, FsKind::Ext3),
            (Origin::Mbr(6), (8192 + 64) * 512, FsKind::Unknown),
        ]
    );
    assert_eq!(layout.regions[0].label.as_deref(), Some("data"));
    assert_eq!(layout.partition(5).unwrap().len, 2048 * 512);
    assert!(layout.partition(2).is_none());
    assert!(layout.notes.is_empty(), "{:?}", layout.notes);
}

#[test]
fn looping_and_escaping_extended_chains_end_with_a_note() {
    // A record that links to itself.
    let mut image = vec![0u8; 4 * MIB];
    mbr_entry(&mut image, 0, 0, 0x0f, 2048, 4096);
    mbr_entry(&mut image, 2048 * 512, 0, 0x83, 64, 128);
    mbr_entry(&mut image, 2048 * 512, 1, 0x05, 0, 4096);
    let layout = read(image);
    assert_eq!(
        layout
            .regions
            .iter()
            .filter(|r| r.origin == Origin::Mbr(5))
            .count(),
        1
    );
    assert!(noted(&layout, "EXTENDED_CHAIN_DAMAGED"));

    // Two records that link to each other, then a link that leaves the extended partition.
    let mut image = vec![0u8; 4 * MIB];
    mbr_entry(&mut image, 0, 0, 0x05, 2048, 4096);
    mbr_entry(&mut image, 2048 * 512, 1, 0x05, 1024, 1);
    mbr_entry(&mut image, 3072 * 512, 1, 0x05, 0, 1);
    assert!(noted(&read(image), "EXTENDED_CHAIN_DAMAGED"));
    let mut image = vec![0u8; 4 * MIB];
    mbr_entry(&mut image, 0, 0, 0x05, 2048, 1024);
    mbr_entry(&mut image, 2048 * 512, 1, 0x05, 4096, 1);
    assert!(noted(&read(image), "EXTENDED_CHAIN_DAMAGED"));
}

#[test]
fn mbr_entries_that_overflow_or_overlap_are_clipped_skipped_and_noted() {
    let mut image = vec![0u8; 4 * MIB];
    mbr_entry(&mut image, 0, 0, 0x83, 2048, 4096);
    mbr_entry(&mut image, 0, 1, 0x83, 4096, u32::MAX);
    mbr_entry(&mut image, 0, 2, 0x83, u32::MAX, u32::MAX);
    let layout = read(image);
    assert_eq!(
        layout
            .regions
            .iter()
            .filter(|r| r.origin != Origin::Found)
            .map(|r| (r.origin, r.start, r.len))
            .collect::<Vec<_>>(),
        [
            (Origin::Mbr(1), 2048 * 512, 4096 * 512),
            (Origin::Mbr(2), 4096 * 512, 4 * MIB as u64 - 4096 * 512),
        ]
    );
    for code in [
        "PARTITION_OUT_OF_RANGE",
        "PARTITION_TRUNCATED",
        "PARTITION_OVERLAP",
    ] {
        assert!(noted(&layout, code), "{code}: {:?}", layout.notes);
    }
    for region in &layout.regions {
        assert!(region.start + region.len <= 4 * MIB as u64);
    }
}

#[test]
fn a_filesystem_boot_sector_is_not_read_as_a_partition_table() {
    let mut image = vec![0u8; MIB];
    put(&mut image, 3, b"NTFS    ");
    // Bytes that would be a table entry if this were an MBR.
    mbr_entry(&mut image, 0, 0, 0x07, 63, 1000);
    let layout = read(image);
    assert_eq!(layout.table, TableKind::None);
    assert_eq!(
        summary(&layout),
        [(Origin::Whole, 0, FsKind::Other("ntfs"))]
    );
}

#[test]
fn mbr_on_4096_byte_sectors_is_recognized_by_what_the_partitions_hold() {
    let mut image = vec![0u8; 8 * MIB];
    mbr_entry(&mut image, 0, 0, 0x83, 256, 512);
    format(&mut image, 256 * 4096, EXT2);
    let layout = read(image.clone());
    assert_eq!(layout.sector_size, 4096);
    assert_eq!(
        summary(&layout),
        [(Origin::Mbr(1), MIB as u64, FsKind::Ext2)]
    );
    assert!(noted(&layout, "SECTOR_SIZE_ASSUMED"));
    // A size reported by the device is taken as given.
    let options = Options {
        sector_size: Some(512),
        ..Options::default()
    };
    let forced = layout_with(image, &options);
    assert_eq!(forced.sector_size, 512);
    assert_eq!(forced.partition(1).unwrap().start, 256 * 512);
}

fn layout_with(image: Vec<u8>, options: &Options) -> Layout {
    layout(&Mem(image), options, &mut |_, _| Ok(())).unwrap()
}

fn gpt_disk(sector: usize) -> Vec<u8> {
    let mut image = vec![0u8; 16 * MIB];
    let per_mib = (MIB / sector) as u64;
    gpt(
        &mut image,
        sector,
        &[
            GptPart {
                first: per_mib,
                last: 2 * per_mib - 1,
                name: "EFI system",
            },
            GptPart {
                first: 2 * per_mib,
                last: 8 * per_mib - 1,
                name: "home",
            },
            GptPart {
                first: 8 * per_mib,
                last: 12 * per_mib - 1,
                name: "",
            },
        ],
    );
    put(&mut image, MIB + 82, b"FAT32   ");
    put(&mut image, MIB + 510, &[0x55, 0xaa]);
    format(&mut image, 2 * MIB, EXT4);
    format(&mut image, 8 * MIB, EXT3);
    image
}

#[test]
fn gpt_is_read_with_512_and_4096_byte_sectors() {
    for sector in [512usize, 4096] {
        let layout = read(gpt_disk(sector));
        assert_eq!(layout.table, TableKind::Gpt);
        assert_eq!(layout.sector_size as usize, sector);
        assert_eq!(
            summary(&layout),
            [
                (Origin::Gpt(1), MIB as u64, FsKind::Other("fat")),
                (Origin::Gpt(2), 2 * MIB as u64, FsKind::Ext4),
                (Origin::Gpt(3), 8 * MIB as u64, FsKind::Ext3),
            ],
            "{sector}"
        );
        let labels: Vec<_> = layout.regions.iter().map(|r| r.label.as_deref()).collect();
        // The table's own name wins. Without one, the Ext volume label is shown.
        assert_eq!(labels, [Some("EFI system"), Some("home"), None]);
        assert_eq!(layout.partition(2).unwrap().len, 6 * MIB as u64);
        assert!(layout.notes.is_empty(), "{sector}: {:?}", layout.notes);
    }
}

#[test]
fn a_damaged_primary_gpt_falls_back_to_the_backup_and_says_so() {
    for sector in [512usize, 4096] {
        let intact = summary(&read(gpt_disk(sector)));
        // Header overwritten, header checksum broken, entry array broken.
        for damage in [sector, sector + 40, 2 * sector + 33] {
            let mut image = gpt_disk(sector);
            image[damage] ^= 0xff;
            let layout = read(image);
            assert_eq!(summary(&layout), intact, "{sector} {damage}");
            assert!(noted(&layout, "GPT_PRIMARY_DAMAGED"), "{sector} {damage}");
        }
        // The whole first megabyte is gone, including the protective MBR.
        let mut image = gpt_disk(sector);
        image[..MIB].fill(0);
        let layout = read(image);
        assert_eq!(summary(&layout), intact);
        assert!(noted(&layout, "GPT_PRIMARY_DAMAGED"));
        // A damaged backup is reported, and the primary still decides.
        let mut image = gpt_disk(sector);
        let end = image.len();
        image[end - sector + 30] ^= 1;
        let layout = read(image);
        assert_eq!(summary(&layout), intact);
        assert!(noted(&layout, "GPT_BACKUP_DAMAGED"));
    }
}

#[test]
fn with_both_gpt_copies_broken_filesystems_are_found_by_their_superblocks() {
    let mut image = gpt_disk(512);
    let end = image.len();
    image[2 * 512 + 33] ^= 0xff;
    image[end - 512 + 30] ^= 1;
    let layout = read(image);
    assert_eq!(layout.table, TableKind::None);
    assert!(noted(&layout, "PARTITION_TABLE_DAMAGED"));
    assert_eq!(
        summary(&layout),
        [
            (Origin::Whole, 0, FsKind::Unknown),
            (Origin::Found, 2 * MIB as u64, FsKind::Ext4),
            (Origin::Found, 8 * MIB as u64, FsKind::Ext3),
        ]
    );
    assert_eq!(layout.regions[1].len, fs_bytes(EXT4) as u64);
}

#[test]
fn gpt_entries_with_impossible_ranges_are_skipped() {
    let mut image = vec![0u8; 4 * MIB];
    gpt(
        &mut image,
        512,
        &[
            GptPart {
                first: 4096,
                last: 2048,
                name: "backwards",
            },
            GptPart {
                first: u64::MAX - 1,
                last: u64::MAX,
                name: "far",
            },
            GptPart {
                first: 0,
                last: u64::MAX,
                name: "all",
            },
            GptPart {
                first: 2048,
                last: 4095,
                name: "fine",
            },
        ],
    );
    let layout = read(image);
    assert_eq!(layout.table, TableKind::Gpt);
    assert_eq!(
        summary(&layout),
        [(Origin::Gpt(4), 2048 * 512, FsKind::Unknown)]
    );
    assert!(noted(&layout, "PARTITION_OUT_OF_RANGE"));
}

#[test]
fn a_disk_formatted_without_partitions_is_one_region() {
    let mut image = vec![0u8; 2 * MIB];
    format(&mut image, 0, EXT4);
    let layout = read(image);
    assert_eq!(layout.table, TableKind::None);
    assert_eq!(summary(&layout), [(Origin::Whole, 0, FsKind::Ext4)]);
    assert_eq!(layout.regions[0].label.as_deref(), Some("data"));
    assert!(layout.notes.is_empty());
}

#[test]
fn without_a_table_filesystems_are_found_and_backups_are_traced_to_the_start() {
    let mut image = vec![0u8; 8 * MIB];
    let first = MIB;
    let second = 4 * MIB + 512 * 3;
    format(&mut image, first, EXT4);
    format(&mut image, second, EXT2);
    // The second filesystem has lost its first megabyte, primary superblock included.
    let backups = second + (1 + PER_GROUP) * BLOCK;
    image[second..backups].fill(0);
    let layout = read(image);
    assert_eq!(
        summary(&layout),
        [
            (Origin::Whole, 0, FsKind::Unknown),
            (Origin::Found, first as u64, FsKind::Ext4),
            (Origin::Found, second as u64, FsKind::Ext2),
        ]
    );
    assert_eq!(layout.regions[1].len, fs_bytes(EXT4) as u64);
    assert!(noted(&layout, "PRIMARY_SUPERBLOCK_MISSING"));
    // No region starts at a backup copy.
    for region in &layout.regions {
        assert_ne!(region.start, backups as u64);
        assert_ne!(region.start, (first + (1 + PER_GROUP) * BLOCK) as u64);
    }
}

#[test]
fn a_superblock_copy_inside_the_journal_is_not_another_filesystem() {
    // The primary superblock is gone. Backups place the filesystem. Deeper inside, the
    // journal holds a copy of the primary superblock, which claims to be a start.
    let mut image = vec![0u8; 4 * MIB];
    let start = MIB;
    format(&mut image, start, EXT4);
    image[start..start + (1 + PER_GROUP) * BLOCK].fill(0);
    let journal_copy = start + (2 * PER_GROUP + 40) * BLOCK;
    put(&mut image, journal_copy, &superblock(EXT4, 0));
    let layout = read(image.clone());
    assert_eq!(
        summary(&layout),
        [
            (Origin::Whole, 0, FsKind::Unknown),
            (Origin::Found, start as u64, FsKind::Ext4),
        ]
    );
    // The same copy with another UUID is a different filesystem and is reported.
    let other = Fs { uuid: 0x77, ..EXT4 };
    put(&mut image, journal_copy, &superblock(other, 0));
    assert_eq!(read(image).regions.len(), 3);
}

#[test]
fn a_primary_copy_without_a_matching_backup_is_marked_unconfirmed() {
    let mut image = vec![0u8; 4 * MIB];
    put(&mut image, MIB + 1024, &superblock(EXT4, 0));
    let layout = read(image);
    assert_eq!(layout.regions[1].origin, Origin::Found);
    assert!(noted(&layout, "SUPERBLOCK_UNCONFIRMED"));
}

#[test]
fn the_default_search_is_bounded_and_the_deep_search_covers_the_disk() {
    let far = QUICK_SEARCH_BYTES as usize + 2 * MIB;
    let mut image = vec![0u8; far + 2 * MIB];
    format(&mut image, far, EXT4);
    let quick = read(image.clone());
    assert_eq!(summary(&quick), [(Origin::Whole, 0, FsKind::Unknown)]);
    assert!(noted(&quick, "SEARCH_LIMITED"));
    let mut seen = Vec::new();
    let deep = layout(
        &Mem(image),
        &Options {
            search_bytes: u64::MAX,
            ..Options::default()
        },
        &mut |done, total| {
            seen.push((done, total));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(deep.regions[1].start, far as u64);
    assert!(!noted(&deep, "SEARCH_LIMITED"));
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0));
    assert_eq!(seen.last().map(|s| s.0), Some((far + 2 * MIB) as u64));
}

#[test]
fn volume_managers_raid_and_encryption_are_named_but_not_readable() {
    let mut image = vec![0u8; 12 * MIB];
    for (slot, start) in [(0, 2048u32), (1, 6144), (2, 10240), (3, 14336)] {
        mbr_entry(&mut image, 0, slot, 0x83, start, 4096);
    }
    put(&mut image, 2048 * 512 + 512, b"LABELONE");
    put(&mut image, 2048 * 512 + 512 + 24, b"LVM2 001");
    put(&mut image, 6144 * 512, b"LUKS\xba\xbe\x00\x02");
    // RAID metadata 1.2 sits 4 KiB into the member.
    put(
        &mut image,
        10240 * 512 + 4096,
        &0xa92b_4efcu32.to_le_bytes(),
    );
    put(&mut image, 10240 * 512 + 4100, &1u32.to_le_bytes());
    // RAID metadata 1.0 sits near the end. The mirrored filesystem starts at byte 0.
    format(&mut image, 14336 * 512, EXT4);
    let tail = 14336 * 512 + ((4096 - 16) & !7) * 512;
    put(&mut image, tail, &0xa92b_4efcu32.to_le_bytes());
    put(&mut image, tail + 4, &1u32.to_le_bytes());
    let layout = read(image);
    let kinds: Vec<_> = layout.regions.iter().map(|r| r.fs).collect();
    assert_eq!(
        kinds,
        [FsKind::Lvm, FsKind::Encrypted, FsKind::Raid, FsKind::Raid]
    );
    assert!(kinds.iter().all(|k| !k.readable()));
    assert_eq!(
        layout
            .notes
            .iter()
            .filter(|n| n.starts_with("CONTAINER_NOT_READABLE"))
            .count(),
        4
    );
    assert!(layout.notes.iter().any(|n| n.contains("mirror")));
}

#[test]
fn a_superblock_before_the_first_partition_is_shown_beside_the_table() {
    let mut image = vec![0u8; 8 * MIB];
    format(&mut image, 0, EXT3);
    mbr_entry(&mut image, 0, 0, 0x83, 8192, 4096);
    format(&mut image, 8192 * 512, EXT4);
    let layout = read(image);
    assert_eq!(
        summary(&layout),
        [
            (Origin::Whole, 0, FsKind::Ext3),
            (Origin::Mbr(1), 8192 * 512, FsKind::Ext4),
        ]
    );
    assert!(noted(&layout, "WHOLE_DISK_SIGNATURE"));
}

#[test]
fn an_empty_source_is_an_error_and_tiny_sources_do_not_panic() {
    assert!(layout(&Mem(Vec::new()), &Options::default(), &mut |_, _| Ok(())).is_err());
    for size in [1usize, 511, 512, 513, 1024, 2047, 4096, 8191] {
        let mut image = vec![0xffu8; size];
        if size >= 512 {
            put(&mut image, 510, &[0x55, 0xaa]);
        }
        let layout = read(image);
        assert!(
            layout
                .regions
                .iter()
                .all(|r| r.start + r.len <= size as u64)
        );
    }
}

#[test]
fn a_stopped_search_returns_the_callers_error() {
    let result = layout(
        &Mem(vec![0u8; 4 * MIB]),
        &Options::default(),
        &mut |_, _| Err(Error::Usage("stopped".into())),
    );
    assert!(matches!(result, Err(Error::Usage(_))));
}

/// Deterministic damage: every result must stay inside the disk, and every run must end.
#[test]
fn damaged_tables_never_escape_the_disk() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut mbr_disk = vec![0u8; 4 * MIB];
    mbr_entry(&mut mbr_disk, 0, 0, 0x83, 2048, 2048);
    mbr_entry(&mut mbr_disk, 0, 1, 0x05, 4096, 4000);
    mbr_entry(&mut mbr_disk, 4096 * 512, 0, 0x83, 64, 1024);
    mbr_entry(&mut mbr_disk, 4096 * 512, 1, 0x05, 2048, 1024);
    mbr_entry(&mut mbr_disk, 6144 * 512, 0, 0x83, 64, 512);
    format(&mut mbr_disk, 2048 * 512, EXT4);
    let mut gpt_small = vec![0u8; 4 * MIB];
    gpt(
        &mut gpt_small,
        512,
        &[GptPart {
            first: 2048,
            last: 6143,
            name: "one",
        }],
    );
    format(&mut gpt_small, 2048 * 512, EXT4);
    // Bytes that decide the structure: both MBR sectors, both GPT headers and entry arrays.
    let hot: [(usize, usize); 6] = [
        (446, 66),
        (4096 * 512 + 446, 66),
        (512, 92),
        (1024, 256),
        (1024 + 2048 * 512, 1024),
        (4 * MIB - 512, 92),
    ];
    let options = Options {
        search_bytes: MIB as u64,
        ..Options::default()
    };
    for round in 0..1500 {
        let mut image = if round % 2 == 0 {
            mbr_disk.clone()
        } else {
            gpt_small.clone()
        };
        for _ in 0..1 + next() % 4 {
            let (at, len) = hot[(next() % hot.len() as u64) as usize];
            let byte = at + (next() % len as u64) as usize;
            image[byte] = next() as u8;
        }
        let size = image.len() as u64;
        let layout = layout_with(image, &options);
        for region in &layout.regions {
            assert!(region.len > 0 && region.start.checked_add(region.len).unwrap() <= size);
        }
        assert!(layout.regions.len() <= 4 + 128 + 128 + 64 + 1);
    }
}
