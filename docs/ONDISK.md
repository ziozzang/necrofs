# On-disk layout register

Ext offsets are little endian, relative to the 1024-byte superblock at byte 1024 unless another structure is named. The journal uses big endian.

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| Ext geometry | blocks_lo 0x04/u32, first_data_block 0x14/u32, log_block_size 0x18/u32, blocks_per_group 0x20/u32, magic 0x38/u16 | Linux ext4 superblock table |
| Ext layout | revision 0x4c/u32, inode_size 0x58/u16, compat/incompat/ro_compat 0x5c/60/64 (u32), desc_size 0xfe/u16, blocks_hi 0x150/u32 | Linux ext4 superblock table; desc_size experiment in §4.2 |
| Journal pointers | journal UUID 0xd0/16 bytes, inode 0xe0/u32, device 0xe4/u32, backup 0x10c/17 u32 | Kernel table; backup awaits inode 8 comparison |
| BG descriptor | bitmap, inode bitmap, inode table 0/4/8 (u32); flags 0x12/u16, high words 0x20/24/28 | Kernel group descriptor table |
| Inode and extent | See SPEC §4.2 and §6.2 for offsets, flags, index, leaf and generation | Review experiment for deleted root; tree depth ≥1 awaits S7 |
| Journal | See SPEC §6.2 for superblock, tag widths, flags, commit and revoke offsets | Kernel journal table; checksum formula awaits stage 3 |
| MAT/HDF5 | See SPEC §4.4 for endian marker, user block, EOF addresses and lengths | MAT endian and compressed element observed; HDF5 EOF unverified |

[Superblock](https://docs.kernel.org/filesystems/ext4/super.html) · [Group descriptors](https://docs.kernel.org/filesystems/ext4/group_descr.html) · [Journal](https://docs.kernel.org/filesystems/ext4/journal.html)

Fixture-confirmed primary geometry in all eight images (absolute magic 0x438, descriptor u16 at 0x4fe when 64BIT is enabled). See PROGRESS for the per-variant values.

## Stage 2 fixture evidence

The pre-deletion tree compares inode number, size, generation and atime/ctime/mtime seconds with debugfs stat, data block membership with testb, and logical-to-physical maps with the original capture. F2 exercises 128-byte inodes and a 1 KiB BGDT at block 2. F3/F4 use 32-byte descriptors. The additional live-map test checks the external extent leaf (ETB0) and double-indirect (DIND) paths. Extended timestamp epochs and 64 KiB directory records still need separate fixtures.

For each deleted image, debugfs bmap <8> 0 identified the journal superblock. Its big-endian word at +0x28 is below. All +0x1c start words were zero. The first 60 bytes at Ext superblock +0x10c matched the 60-byte i_block field at inode 8 +0x28, located with debugfs imap <8>. The final two backup words and tag checksum calculations were not compared.

| Variant | Journal first physical block | JBD2 incompat |
|---|---:|---:|
| F1 | 15 | 0x12 |
| F2 | 16385 | 0x12 |
| F3 | 11 | 0x00 |
| F4 | 1037 | 0x01 |

The earlier review observed 0x13 on default ext4. The current fixtures still exercise the 16-byte V3 tag format.

Stage 3 checked all 18 F1 and 22 F2 V3 copies. F1 physical block 16 at +0x0c names home block 25, +0x18 contains tag CRC 0x13d0d5af, and +0x1c holds 16 zero UUID bytes. F3/F4 exercised 16 copies each without tag checksums. Synthetic rings cover both legacy widths, both padded V2 widths, V3, escaped payloads and wraparound.

Stage 4 crash snapshots have a nonzero JBD2 start at +0x1c. The start/sequence pairs are 14/6 (F1), 17/6 (F2), 14/6 (F3) and 12/5 (F4). Seven distinct committed home blocks were overlaid in each case. Restoring both F1 home bitmaps and the matching group descriptor from before deletion made debugfs report a recovered data block in use. Read-only journal replay still recovered the free allocation state for all nine files.

Stage 5 recovered a five-entry external extent leaf on F1 from the journal with its home block cleared. F4 retained the indirect table for a 513-block NumPy array. The MAT v5 compressed and ordinary fixtures both yield the variable name `signal`. F1's MATLAB 7.3 fixture has the HDF5 signature at +512 and the EOF field includes those 512 bytes. For eight-byte offsets the EOF field starts at 0x28, 0x2C and 0x1C in versions 0, 1 and 2/3 respectively.

## Partition tables and container signatures

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| MBR | entries at 446, 16 bytes each: status 0, type 4, first sector 8/u32, sector count 12/u32. Signature 55 AA at 510. Type 0xEE is the GPT protective entry. Types 0x05, 0x0F, 0x85 are extended. | Classic PC partition record. Checked with images built in the tests. Not compared with a table written by fdisk. |
| Extended boot record | same layout. Entry 0 is a logical partition relative to this record. Entry 1 links to the next record relative to the extended partition. | Same. |
| GPT header | signature "EFI PART" at 0, header size 12/u32, header CRC-32 16/u32, own LBA 24/u64, alternate LBA 32/u64, entry array LBA 72/u64, entry count 80/u32, entry size 84/u32, entry array CRC-32 88/u32. Primary at LBA 1, backup at the last LBA. | UEFI Specification 2.10, section 5.3. CRC-32 checked against the standard value for "123456789". Not compared with a table written by a partitioning tool. |
| GPT entry | type GUID 0/16 bytes, first LBA 32/u64, last LBA 40/u64 inclusive, name 56/72 bytes UTF-16LE. | Same. |
| Ext identity | state 0x3a/u16, errors 0x3c/u16, creator OS 0x48/u32, block group of this copy 0x5a/u16, UUID 0x68/16 bytes, volume name 0x78/16 bytes. | Kernel superblock table. Group numbers 0, 1 and 3 and the UUID were read from the 1 KiB-block fixture: primary and backups carry their own group number and one UUID. |
| LVM2 | "LABELONE" at the start of one of the first four 512-byte sectors, "LVM2 001" 24 bytes later. | LVM2 on-disk format description. Unverified against a real physical volume. |
| LUKS, BitLocker | "LUKS" BA BE at 0; "-FVE-FS-" at 3. | LUKS on-disk format specification; BitLocker volume header. Unverified against real volumes. |
| Linux md | magic a92b4efc (little endian) with major version 1 at byte 0 (1.1), 4096 (1.2) or at the 4 KiB boundary 8 to 12 KiB before the end (1.0); major version 0 in the last 64 KiB-aligned block (0.90). | Linux RAID superblock formats. Unverified against real members. |
| Fixed VHD footer (tests only) | 512 bytes after the raw image, big endian, "conectix" at 0, disk type 2, ones' complement checksum at 64. | Microsoft Virtual Hard Disk Image Format Specification. Unverified until Windows attaches one in CI. |

## FAT12, FAT16, FAT32 and exFAT

All values are little endian. Offsets of the boot sector and of directory entries are relative to their own start; cluster N starts at the heap offset plus (N - 2) cluster sizes. Every row was checked only against images the tests build byte by byte from the specifications. None was compared with a volume written by Windows, macOS, a camera, mkfs.fat or mkexfatfs.

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| FAT boot sector (BPB) | jump 0 (EB xx 90 or E9), bytes per sector 11/u16 (512 to 4096), sectors per cluster 13/u8 (power of two), reserved sectors 14/u16 (not 0), FATs 16/u8, root entries 17/u16 (0 on FAT32), total sectors 19/u16 or 32/u32, media 21/u8 (F0 or F8 to FF), FAT size 22/u16 or 36/u32, 55 AA at 510 | fatgen103 section 3.1 to 3.3 |
| FAT type | clusters = (total - reserved - FATs x FAT size - root sectors) / sectors per cluster; below 4085 FAT12, below 65525 FAT16, else FAT32. The type string at 54 or 82 is ignored | fatgen103 section 4 |
| FAT32 extended BPB | flags 40/u16 (bit 7: one active FAT, bits 0-3 which), root cluster 44/u32, FSInfo sector 48/u16, backup boot sector 50/u16 (normally 6), boot signature 66 (29), volume ID 67/u32, label 71/11 bytes. FAT12/16: signature 38, volume ID 39/u32, label 43/11 bytes | fatgen103 section 3.2 and 3.3 |
| FSInfo | 41615252 at 0, 61417272 at 484, AA550000 at 508. Hints only, never used | fatgen103 section 5 |
| FAT entries | FAT12 packed 12 bits (entry N at N + N/2, odd entries shifted right 4), FAT16 u16, FAT32 u32 masked to 28 bits. 0 free, FF7/FFF7/0FFFFFF7 bad, FF8+/FFF8+/0FFFFFF8+ end of chain. Entry 1 bit 15 (FAT16) or bit 27 (FAT32) clear: not unmounted cleanly; bit 14 or 26 clear: disk error seen | fatgen103 section 4 |
| Directory entry, 32 bytes | name 0/11 bytes (first byte E5 deleted, 00 end, 05 stands for E5), attributes 11 (10 folder, 08 label, 0F long name), first cluster high 20/u16 (FAT32 only), write time 22/u16, write date 24/u16, first cluster low 26/u16, size 28/u32. Date: bits 15-9 year since 1980, 8-5 month, 4-0 day; time: 15-11 hours, 10-5 minutes, 4-0 two-second units | fatgen103 section 6 |
| Long-name entry | order 0 (40 marks the last part; E5 when deleted), characters 1/10 bytes, attributes 11 (0F), type 12 (0), checksum 13, characters 14/12 bytes, cluster 26/u16 (0), characters 28/4 bytes. 13 UTF-16 units per entry, 0000 then FFFF padding. Checksum: sum = rotate-right-by-one(sum) + byte over the 11 short-name bytes | fatgen103 section 7 |
| exFAT main boot sector | jump EB 76 90, "EXFAT   " at 3, 53 zero bytes at 11, volume length 72/u64 sectors, FAT offset 80/u32, FAT length 84/u32, heap offset 88/u32, cluster count 92/u32, root cluster 96/u32, serial 100/u32, revision 104/u16, volume flags 106/u16 (bit 0 active FAT, bit 1 dirty), bytes-per-sector shift 108 (9 to 12), sectors-per-cluster shift 109 (sum at most 25), FATs 110 (1 or 2), percent in use 112, 55 AA at 510 | exFAT specification section 3.1 |
| exFAT boot checksum | sectors 0 to 10 summed with sum = rotate-right-by-one(sum) + byte, skipping bytes 106, 107 and 112; sector 11 repeats the u32. The backup boot region is sectors 12 to 23 | exFAT specification section 3.4 |
| exFAT FAT | u32 entries; 0 free, FFFFFFF7 bad, FFFFFFFF end of chain. Undefined for clusters the bitmap marks free | exFAT specification section 4.1 |
| exFAT entry types | bit 7 InUse (cleared on deletion), 81 allocation bitmap (first cluster 20/u32, length 24/u64; bit 0 of byte 0 is cluster 2), 82 up-case table (checksum 4/u32, first cluster 20, length 24), 83 volume label (count 1, UTF-16 at 2), 85 file, C0 stream extension, C1 file name, 00 end of directory | exFAT specification sections 6.2, 7.1, 7.2, 7.3 |
| exFAT file entry | secondary count 1, set checksum 2/u16 (rotate-right-by-one 16-bit sum over every entry of the set, skipping bytes 2 and 3), attributes 4/u16 (10 folder), modified 12/u32, 10 ms 21, UTC offset 23 (bit 7 valid, signed 15-minute steps in bits 0-6). Timestamp bits 31-25 year since 1980, 24-21 month, 20-16 day, 15-11 hours, 10-5 minutes, 4-0 two-second units | exFAT specification sections 6.3 and 7.4 |
| exFAT stream extension | flags 1 (bit 0 allocation possible, bit 1 NoFatChain), name length 3, name hash 4/u16 (rotate-right 16-bit sum over the up-cased name, low byte then high byte), valid data length 8/u64, first cluster 20/u32, data length 24/u64. File name entries hold 15 UTF-16 units each from byte 2 | exFAT specification sections 7.6 and 7.7 |
| exFAT up-case table | u16 per character; FFFF followed by a count maps that many characters to themselves. Checksum as the boot checksum, over every byte | exFAT specification section 7.2 |

[fatgen103](https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc) · [exFAT file system specification](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification)

The values tested on built images: FAT12 with 2,847 clusters of 512 bytes, FAT16 with 4,200, FAT32 with 65,600, and exFAT with 1,024 clusters of 4 KiB, a compressed up-case table of 60 bytes, NoFatChain files and chained, fragmented files.

## HFS+ and HFSX (Apple TN1150)

All values are big endian except the HFS+ journal when its `endian` marker at offset `0x04` indicates little endian. Offsets below are taken exclusively from Apple Technical Note TN1150 ("HFS Plus Volume Format"). No GPL source was read. Every row was checked only against images built byte by byte in the tests, not against a volume formatted by macOS.

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| HFS wrapper MDB | signature `BD` at 0x00/u16, allocation block size 0x14/u32, first block sector 0x1C/u16, embedded signature `H+`/`HX` at 0x7C/u16, start block 0x7E/u16, block count 0x80/u16 | Apple TN1150 |
| Volume Header (512 B at +1024, alternate at end − 1024) | signature 0x00/u16 (`H+` v4 / `HX` v5), version 0x02/u16, attributes 0x04/u32 (bit 8 unmounted, bit 13 journaled), journalInfoBlock 0x0C/u32, dates 0x10/0x14 (seconds since 1904-01-01 UTC), file/folder counts 0x20/0x24, blockSize 0x28/u32, totalBlocks 0x2C/u32, freeBlocks 0x30/u32, nextCatalogID 0x40/u32, allocation/extents/catalog/attributes forks at 0x70/0xC0/0x110/0x160 (80 B each) | Apple TN1150 |
| ForkData & Extent | logicalSize 0x00/u64, clumpSize 0x08/u32, totalBlocks 0x0C/u32, 8 inline extents at 0x10 (each: startBlock u32, blockCount u32) | Apple TN1150 |
| Allocation file | MSB-first bitmap: block `b` is bit `7 - (b % 8)` of byte `b / 8` | Apple TN1150 |
| B-tree node & header | descriptor (14 B): fLink 0x00/u32, bLink 0x04/u32, kind 0x08/i8 (−1 leaf, 0 index, 1 header, 2 map), height 0x09/u8, numRecords 0x0A/u16; backward u16 record offset table at node end. Header record (106 B): depth 0x00/u16, rootNode 0x02/u32, leafRecords 0x06/u32, firstLeaf 0x0A/u32, nodeSize 0x12/u16, totalNodes 0x16/u32, keyCompareType 0x25/u8 (`0xBC` binary/case-sensitive HFSX, `0xCF` case-folding HFS+), attributes 0x26/u32 (bit 1 big keys) | Apple TN1150 |
| Catalog records | key: keyLength u16, parentID u32, UTF-16BE name length u16 + code units. Folder (0x0001, 88 B): folderID 0x08/u32, dates 0x0C/0x10. File (0x0002, 248 B): fileID 0x08/u32, dates 0x0C/0x10, owner/group/mode/special 0x20/0x24/0x2A/0x2C, Finder type/creator 0x30/0x34 (`hlnk`/`hfs+` for hard links pointing to `HFS+ Private Data/iNode<N>`), dataFork 0x58, resourceFork 0xA8 | Apple TN1150 |
| Extents overflow | key: keyLength u16 (10), forkType u8 (0x00 data, 0xFF resource), pad u8, fileID u32, startBlock u32; value: 8 extent descriptors (64 B) | Apple TN1150 |
| Journal | `JournalInfoBlock`: flags 0x00/u32 (bit 0 in-FS, bit 1 external, bit 2 needs init), offset 0x24/u64, size 0x2C/u64. `journal_header`: magic 0x00 (`0x4A4E4C78`), endian 0x04 (`0x12345678`), start 0x08/u64, end 0x10/u64, size 0x18/u64, blhdr_size 0x20/u32, checksum 0x24/u32, jhdr_size 0x28/u32, optional sequence_num 0x2C/u32. `block_list_header`: max_blocks 0x00/u16, num_blocks 0x02/u16, bytes_used 0x04/u32, checksum 0x08/u32, `binfo[]` at 0x10 (16 B each: bnum u64 512-byte sector, bsize u32, next u32). Rolling checksum: `cksum = (cksum << 8) ^ (cksum + byte)`, finalized with `~cksum` | Apple TN1150 |

## APFS (Apple File System Reference)

All values are little endian. Offsets are taken exclusively from Apple's public "Apple File System Reference" specification and Apple's open-source BSD-3-Clause LZFSE reference (`docs/licenses/lzfse.txt`). No GPL source was read. Every row was checked only against synthetic images built in tests, not against a container written by macOS.

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| `obj_phys_t` (32 B) | Fletcher-64 checksum 0x00/u64 (computed over bytes 8..end mod `0xFFFFFFFF`), oid 0x08/u64, xid 0x10/u64, type 0x18/u32 (low 16 bits), subtype 0x1C/u32 | Apple File System Reference |
| `nx_superblock_t` | magic `"NXSB"` 0x20/u32, block_size 0x24/u32, block_count 0x28/u64, UUID 0x48/16 B, xp_desc_blocks 0x68/u32, xp_desc_base 0x70/u64, xp_desc_index 0x88/u32, xp_desc_len 0x8C/u32, spaceman_oid 0x98/u64, omap_oid 0xA0/u64, max_file_systems 0xB4/u32, fs_oid[] 0xB8 | Apple File System Reference |
| `omap_phys_t` (88 B) | flags 0x20/u32, tree_oid 0x30/u64. Keys: `(oid u64, xid u64)`; values: `(flags u32, size u32, paddr u64)` | Apple File System Reference |
| `apfs_superblock_t` | magic `"APSB"` 0x20/u32, fs_index 0x24/u32, meta_crypto 0x60 (20 B), omap_oid 0x80/u64, root_tree_oid 0x88/u64, extentref_tree_oid 0x90/u64, snap_meta_tree_oid 0x98/u64, num_snapshots 0xE0/u64, vol_uuid 0xF0/16 B, fs_flags 0x108/u64 (`0x01` unencrypted, `0x08` one-key, `0x10` keybag), volname 0x2C0/256 B | Apple File System Reference |
| `btree_node_phys_t` (56 B) | flags 0x20/u16 (1 root, 2 leaf, 4 fixed KV), level 0x22/u16, nkeys 0x24/u32, table_space 0x28 (off/len u16), free_space 0x2C; TOC at 0x38 (4 B `kvoff_t` or 8 B `kvloc_t`); `btree_info_t` (40 B) at end of root node | Apple File System Reference |
| FS-tree records | key header u64: upper 4 bits type (1 snap meta, 3 inode, 4 xattr, 8 file extent, 9 drec), lower 60 bits object id. Inode (92 B + `xf_blob_t`), hashed drec (len/hash u32 + UTF-8 name), file extent (logical u64 -> len/flags u64 + phys_block u64), xattr (embedded or stream dstream_id), snapshot metadata (sblock_oid, name) | Apple File System Reference |
| `com.apple.decmpfs` | magic `"fpmc"` 0x00/u32, compression_type 0x04/u32 (3/4 zlib, 7/8 LZVN, 11/12 LZFSE), uncompressed_size 0x08/u64. Type 4 uses BE resource fork header + LE `(off, len)` chunk table; types 8/12 use LE u32 chunk offset table. LZFSE supports `bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$` | Apple BSD-3-Clause LZFSE reference (`docs/licenses/lzfse.txt`) |

[Apple TN1150](https://developer.apple.com/library/archive/technotes/tn/tn1150.html) · [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) · [Apple LZFSE (BSD-3-Clause)](https://github.com/lzfse/lzfse)

## NTFS

All integer fields on disk are little endian. Offsets below are relative to each structure's own start. Constants live in `src/fs_ntfs/layout.rs`. Every entry was validated solely against synthetic disk images built in `tests/common/ntfs.rs` from public format documentation; no GPL source code was read, and no volume formatted by Windows or `mkntfs` has been tested yet.

| Structure | Fields (byte offset, width) | Evidence |
|---|---|---|
| Boot sector (BPB) | jump 0 (3 bytes), OEM ID 3/8 bytes (`"NTFS    "` or `"-FVE-FS-"` for BitLocker), bytes per sector 0x0B/u16 (512–4096), sectors per cluster 0x0D/u8 (power of two, or negative `i8` encoding `2^\|n\|`), reserved sectors 0x0E/u16 (0), total sectors 0x28/u64, `$MFT` LCN 0x30/u64, `$MFTMirr` LCN 0x38/u64, clusters per MFT record 0x40/i8, clusters per index buffer 0x44/i8 (negative `n` encodes `2^\|n\|` bytes), volume serial 0x48/u64, signature `55 AA` at 0x1FE | Microsoft NTFS Technical Reference; backup boot sector sits in the last sector of the volume |
| MFT `FILE` record | magic `"FILE"` at 0, USA offset 0x04/u16, USA count 0x06/u16, `$LogFile` sequence number (LSN) 0x08/u64, sequence number 0x10/u16, link count 0x12/u16, first attribute offset 0x14/u16, flags 0x16/u16 (`0x0001` in use, `0x0002` directory), bytes used 0x18/u32, bytes allocated 0x1C/u32, base record reference 0x20/u64 (lower 48 bits record number, upper 16 bits sequence number) | Public NTFS on-disk documentation; USA fixup stride is always 512 bytes |
| Attribute header | type 0x00/u32 (`0xFFFFFFFF` end), length 0x04/u32, non-resident flag 0x08/u8, name length 0x09/u8 (UTF-16 units), name offset 0x0A/u16, flags 0x0C/u16 (`0x0001` compressed, `0x4000` encrypted, `0x8000` sparse), attr ID 0x0E/u16; resident value length 0x10/u32, value offset 0x14/u16; non-resident lowest VCN 0x10/u64, highest VCN 0x18/u64, run offset 0x20/u16, compression unit 0x22/u16, data size 0x30/u64 | Public NTFS attribute format documentation |
| `$STANDARD_INFORMATION` (`0x10`) | created 0x00, modified 0x08, MFT changed 0x10, accessed 0x18 (u64 Windows FILETIME, 100-ns ticks since 1601-01-01 UTC), file attributes 0x20/u32 (`0x4000` encrypted) | Microsoft FILETIME & file attribute constants |
| `$ATTRIBUTE_LIST` (`0x20`) | type 0x00/u32, record length 0x04/u16, name length 0x06/u8, name offset 0x07/u8, lowest VCN 0x08/u64, MFT reference 0x10/u64, attr ID 0x18/u16 | Public NTFS attribute list layout |
| `$FILE_NAME` (`0x30`) | parent reference 0x00/u64, timestamps 0x08..0x28, real size 0x30/u64, file attributes 0x38/u32, name length 0x40/u8 (UTF-16 units), namespace 0x41/u8 (0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS), UTF-16LE name at 0x42 | Public NTFS file name layout |
| Data runlist | header byte: low nibble `len_size` (1–8), high nibble `off_size` (0–8; 0 = sparse hole, does not update LCN baseline); `len_size`-byte unsigned cluster count followed by `off_size`-byte signed delta LCN; `0x00` terminates | Public NTFS runlist encoding |
| LZNT1 compression | 16-bit chunk header (`0x0000` end; bits 14–12 signature `0b011`; bit 15 compressed; bits 11–0 `chunk_len - 1`); 16-cluster default compression units (allocated prefix + sparse tail = compressed; full allocated unit = raw); compressed chunk uses 8-bit LSB flag bytes and dynamic displacement/length split | [MS-XCA §2.5.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/f3c9f72e-6059-4d4d-9682-151f5b3a0548) |
| Directory index (`$INDEX_ROOT` `0x90`, `$INDEX_ALLOCATION` `0xA0`) | `$INDEX_ROOT`: indexed attr type 0x00/u32, index block size 0x08/u32, node header at 0x10. `INDX` block: magic `"INDX"` at 0, USA at 0x04/0x06, VCN 0x10/u64, node header at 0x18. Entry: MFT ref 0x00/u64, length 0x08/u16, key length 0x0A/u16, flags 0x0C/u16 (`0x01` subnode VCN at `len - 8`, `0x02` last), `$FILE_NAME` key at 0x10 | Public NTFS B+tree index format |
| `$LOGGED_UTILITY_STREAM` (`0x100`) | Named `"$EFS"` on EFS-encrypted files (alongside `FILE_ATTRIBUTE_ENCRYPTED` / `ATTR_FLAG_ENCRYPTED`) | Public NTFS/EFS metadata documentation |
| `$UsnJrnl:$J` (`USN_RECORD_V2`/`V3`) | record length 0x00/u32, major version 0x04/u16 (2 or 3); V2: file ref 0x08/u64, parent ref 0x10/u64, USN 0x18/u64, timestamp 0x20/u64, reason 0x28/u32 (`0x200` `FILE_DELETE`), attrs 0x34/u32, name len 0x38/u16, name off 0x3A/u16; V3 uses 128-bit refs at 0x08 and 0x18, pushing later fields by +0x10 | [Microsoft USN_RECORD_V2 / V3 docs](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) |
| `$LogFile` (`RSTR`, `RCRD`) | `RSTR`: magic `"RSTR"`, USA 0x04/0x06, system/log page size 0x14/0x18, restart area offset 0x1C/u16, minor/major version 0x1E/0x20; restart area `current_lsn` 0x00/u64, `log_clients` 0x08/u16, `client_array_offset` 0x1A/u16, `file_size` 0x20/u64, client `oldest_lsn` 0x00/u64. `RCRD`: magic `"RCRD"`, USA 0x04/0x06, `last_lsn` 0x08/u64, `next_record_offset` 0x18/u16, `last_end_lsn` 0x20/u64; log records carry `this_lsn` 0x00/u64, `client_data_length` 0x18/u32, `record_type` 0x20/u32 | Public NTFS `$LogFile` format notes; full redo/undo replay is not publicly documented by Microsoft and is not attempted |

## Virtual disk containers

All container parsers live in `src/disk/container/` and auto-detect strictly from magic bytes (never file extensions alone). No GPL source was read, and zero new external crates were added. Every entry was validated solely against synthetic container images built in `tests/common/containers.rs`; containers produced by QEMU, Hyper-V, VMware, VirtualBox, or `hdiutil` have not been tested yet.

| Container | Fields (byte offset, width) | Public specification |
|---|---|---|
| VHD (Fixed / Dynamic) | 512 B footer at EOF − 512 (big endian): cookie `"conectix"` 0x00, features 0x08/u32, format version 0x0C/u32 (`0x00010000`), data offset 0x10/u64 (`u64::MAX` fixed), current size 0x30/u64, disk type 0x3C/u32 (2 fixed, 3 dynamic, 4 differencing refused), ones'-complement checksum 0x40/u32. Dynamic header (1024 B): `"cxsparse"` 0x00, BAT offset 0x10/u64, version 0x18/u32, max entries 0x1C/u32, block size 0x20/u32, checksum 0x24/u32. BAT entries are BE u32 sector offsets (`0xFFFFFFFF` unallocated); each block begins with an MSB-first sector bitmap rounded to 512 B | Microsoft *Virtual Hard Disk Image Format Specification* v1.0 |
| VHDX (Fixed / Dynamic) | Little endian: `"vhdxfile"` at 0x00. Headers (4 KiB at 64 KiB / 128 KiB): `"head"` 0x00, CRC-32C checksum 0x04/u32, sequence 0x08/u64, `LogGuid` 0x30/16 B (non-zero refused), log version 0x40/u16 (0), version 0x42/u16 (1). Region tables (64 KiB at 192 KiB / 256 KiB): `"regi"` 0x00, CRC-32C 0x04/u32, entry count 0x08/u32, 32 B entries (BAT GUID `2DC27766-...`, Metadata GUID `8B7CA206-...`). Metadata `"metadata"` supplies File Parameters (block size, fixed/HasParent flags), Virtual Disk Size, and Logical Sector Size. BAT entries are LE u64: bits 0–2 state (6 fully present, 7 differencing refused), bits 20–63 file offset in MiB; bitmap slots interleave every `chunk_ratio = (2^23 * logical_sector) / block_size` blocks | Microsoft `[MS-VHDX]` Virtual Hard Disk v2 Format Specification |
| QCOW / QCOW2 (v1–v3) | Big endian: magic `"QFI\xfb"` 0x00, version 0x04/u32 (1–3), backing offset/size 0x08/0x10 (non-zero refused). v1: size 0x18/u64, `cluster_bits` 0x20/u8, `l2_bits` 0x21/u8, `crypt_method` 0x24/u32 (non-zero refused), `l1_table_offset` 0x28/u64; compressed bit 63 with shift `63 - cluster_bits`. v2/v3: `cluster_bits` 0x14/u32, size 0x18/u64, `crypt_method` 0x20/u32, `l1_size` 0x24/u32, `l1_table_offset` 0x28/u64. v3 adds `incompatible_features` 0x48/u64 (dirty warns `CONTAINER_DIRTY`; corrupt/external-data/extended-L2 refused), `header_length` 0x64/u32, `compression_type` 0x68/u8 (0 zlib deflate ok, zstd refused). L2 bit 62 compressed uses `x = 62 - (cluster_bits - 8)` and raw deflate via `flate2::read::DeflateDecoder`; bit 0 marks zero clusters | QEMU `docs/interop/qcow2.txt` & public QCOW v1 format |
| VMDK (`KDMV` sparse / streamOptimized / flat) | Sparse header (512 B LE): `"KDMV"` 0x00, version 0x04/u32 (1–3), flags 0x08/u32 (bit 16 compressed, bit 17 markers), capacity 0x0C/u64 sectors, `grainSize` 0x14/u64 sectors, `numGTEsPerGT` 0x2C/u32, `gdOffset` 0x38/u64 (`u64::MAX` reads footer at EOF − 1024 preceded by marker type 3), `overHead` 0x40/u64 sectors, `compressAlgorithm` 0x4D/u16 (0 none, 1 zlib). GTE `0` unallocated, `1` zeroed. Compressed grains start with a 12 B `(lba: u64, size: u32)` marker followed by zlib data. Flat descriptors (`# Disk DescriptorFile`) accept only a single same-directory `FLAT` regular file without symlinks or path traversal | VMware *Virtual Disk Format 5.0* |
| VDI (Fixed / Dynamic) | Little endian: signature `0xbeda107f` at 0x40, version 0x44/u32 (major 1), type 0x4C/u32 (1 dynamic, 2 fixed), `offBlocks` 0x154/u32, `offData` 0x158/u32, `cbDisk` 0x170/u64, `cbBlock` 0x178/u32, `cbBlockExtra` 0x17C/u32, `cBlocks` 0x180/u32. Dynamic block map holds LE u32 indices (`0xFFFFFFFF` unallocated, `0xFFFFFFFE` zero/discarded) | VirtualBox public VDI header layout |
| DMG (Apple UDIF) | Big endian: 512 B `koly` trailer at EOF − 512 (`"koly"` 0x00, version 0x04/u32 = 4, header size 0x08/u32 = 512, `DataForkOffset` 0x18/u64, `DataForkLength` 0x20/u64, `XMLOffset` 0xD8/u64, `XMLLength` 0xE0/u64, `SectorCount` 0x1EC/u64). XML plist `resource-fork -> blkx -> [] -> Data` decodes base64 `mish` headers (204 B, `first_sector` 0x08/u64, `data_fork_offset` 0x18/u64, chunk count 0xC8/u32) followed by 40 B chunk entries (`type` 0x00, `sector_num` 0x08, `sector_count` 0x10, `comp_off` 0x18, `comp_len` 0x20). Supports `0x00000000`/`0x00000002` zero, `0x00000001` raw, `0x80000005` zlib (`flate2`), `0x80000007` LZFSE (`fs_mac::apfs::decmpfs::decode_lzfse`); `encrcdsa`, ADC, bzip2, and LZMA/XZ are refused honestly | Public Apple UDIF `koly`/`blkx`/`mish` layout; LZFSE BSD-3-Clause (`docs/licenses/lzfse.txt`) |

## Partition table editing (`src/part/`)

GPT layout strictly follows the UEFI Specification §5.3 ("GUID Partition Table (GPT) Disk Layout") and MBR layout strictly follows the classic 16-byte PC partition entry at offset 446 with signature `0x55 0xAA` at offset 510. IEEE 802.3 CRC-32 reuses `crate::disk::crc32`. Pre-write backups use the `NFPART01` format (magic + LE `u32` header length + JSON metadata + raw concatenated sector payloads covered by SHA-256). No GPL source code was read and no external crates were added.

| Structure | Fields (byte offset, width) | Public spec |
|---|---|---|
| Protective MBR / PC MBR | Bootstrap code 0x000 (446 B; 440 B kept on GPT edits), 4 entries at 0x1BE (16 B each: status 0x00, CHS 0x01..0x04, type 0x04, end CHS 0x05..0x08, start LBA 0x08/u32 LE, sector count 0x0C/u32 LE), signature `55 AA` at 0x1FE; protective GPT type is `0xEE` | PC BIOS MBR layout; UEFI §5.2.3 |
| GPT Header (Primary LBA 1, Backup last LBA) | `"EFI PART"` 0x00, revision 0x08/u32 (`0x00010000`), header size 0x0C/u32 (92), header CRC32 0x10/u32, `my_lba` 0x18/u64, `alternate_lba` 0x20/u64, `first_usable_lba` 0x28/u64, `last_usable_lba` 0x30/u64, disk GUID 0x38/16 B, `entries_lba` 0x48/u64, entry count 0x50/u32 (128), entry size 0x54/u32 (128), entries CRC32 0x58/u32 | UEFI Specification §5.3.2 |
| GPT Partition Entry | type GUID 0x00/16 B, unique GUID 0x10/16 B, `first_lba` 0x20/u64, `last_lba` 0x28/u64, attributes 0x30/u64, UTF-16LE name 0x38/72 B (36 code units) | UEFI Specification §5.3.3 |
| `.nfpart` Backup | magic `"NFPART01"` 0x00/8 B, header length 0x08/u32 LE (<= 1 MiB), UTF-8 JSON header (`schema: 1`, `disk_size`, `sector_size`, `ranges`, `payload_sha256`), raw payload bytes | Internal necrofs format (`src/part/backup.rs`) |
