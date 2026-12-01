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
