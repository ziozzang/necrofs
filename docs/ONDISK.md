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
