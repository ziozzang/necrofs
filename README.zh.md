# necrofs

[English](README.md) · [한국어](README.ko.md) · **简体中文** · [日本語](README.ja.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt.md) · [Español](README.es.md)

跨平台、免挂载的磁盘恢复、取证分析、S.M.A.R.T. 健康检查、智能镜像/克隆、双镜像差异对比、操作系统痕迹提取、通用未分配空间雕刻、YARA-lite 规则匹配、离线 HTML/Markdown 报告、加密卷解锁（需用户提供密钥）、完整性检查、纯 Rust 分区格式化与只读 HTTP 证据服务工具 — 以单一静态可执行文件、可嵌入的 Rust 库 crate **以及** C/Python 绑定形式提供。necrofs 直接且**默认以只读方式**读取物理驱动器、原始 `.img` 文件、虚拟磁盘容器（`.vhd`、`.vhdx`、`.qcow2`、`.vmdk`、`.vdi`、`.dmg`）、取证镜像（`.E01`、`.aff4`）以及远程 HTTP/HTTPS 字节范围 URL — 在 Linux、macOS 和 Windows 上均无需内核挂载。

![左侧为已删除文件，右侧为恢复目录](docs/images/files.png)

> **第一步：立即停止使用该磁盘。** 任何写入都可能永久覆盖已删除的数据。请卸载该驱动器，并将恢复的文件保存到另一块磁盘。

## 遭遇勒索软件攻击或磁盘故障？

立即断电，**切勿**启动或挂载受影响的驱动器，改用另一台计算机以严格只读方式检查它。

- **在消失前找回已删除的原文件**：许多勒索软件家族会将加密副本写入新文件并删除原文件，或留下事故前的快照和日志历史记录。直接免挂载读取原始字节，可让 necrofs 在启动或挂载重放日志之前，从 **Ext3/Ext4 JBD2 日志**、**APFS 快照与检查点**、**HFS+ 环形日志**、**NTFS `$MFT` / `$UsnJrnl`** 和 **FAT/exFAT 目录项** 中恢复已删除的原始文件。
- **免挂载跨系统救援**：在任意操作系统上直接从无法启动的驱动器、其他系统的 U 盘、虚拟机磁盘以及取证容器中提取存活和已删除文件，覆盖 Linux Ext、macOS HFS+/APFS（在 Linux 和 Windows 上自动执行韩文 NFD→NFC 组合）、Windows NTFS 以及 FAT/exFAT。
- **单一静态二进制与 Rust 库覆盖完整响应流程**：先检查驱动器 S.M.A.R.T. 健康状态（`necrofs smart` / `devices --smart`）；将故障盘制作成原始镜像（可选 `--used-only`、`.zst`/`.gz`、分卷）、E01 或 AFF4；执行智能直接克隆（`necrofs clone`）；使用多哈希/IOC、MACB 时间线和 Sleuth Kit bodyfile 进行分诊；检查完整性；调整或恢复分区大小；并在获得明确授权后执行严格门控的免挂载写入或选择性清零。

## 功能矩阵

### 文件系统（12 大系列）

| 文件系统 | 只读扫描与恢复 | 存活文件复制 | 定向 `--only` | `check`（只读） | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | 支持（经 JBD2 `VERIFIED`） | 支持 | 支持 | 支持 | 选择性安全修复 | 支持（扩容与缩容） | Ext4 | 支持 | 支持（含 JBD2） |
| **XFS (v4 / v5 CRC32C)** | 支持（经 AGI/日志 `RECORDED_RUN` / `HEURISTIC`） | 支持 | 支持 | 支持 | 拒绝（`XFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **Btrfs（单设备）** | 支持（快照、孤立节点、zlib/LZO/zstd） | 支持 | 支持 | 支持 | 拒绝（`BTRFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **F2FS** | 支持（双检查点、NAT/SIT、孤立节点） | 支持 | 支持 | 支持 | 拒绝（`F2FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **OpenZFS（单 vdev / 镜像）** | 支持（快照、检查点、LZ4/gzip/zstd） | 支持 | 支持 | 支持 | 拒绝（`ZFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **ISO 9660（Joliet / Rock Ridge）** | 支持（存活文件） | 支持 | 支持 | 支持 | 拒绝（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **UDF 2.60** | 支持（存活文件） | 支持 | 支持 | 支持 | 拒绝（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **SquashFS v4.0（gzip/LZ4/zstd）** | 支持（存活文件） | 支持 | 支持 | 支持 | 拒绝（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | 支持（`RECORDED_RUN` / `HEURISTIC`） | 支持 | 支持 | 支持 | 选择性安全修复 | FAT16/32（扩容与缩容） | FAT16/32 | FAT16/32 | 支持 |
| **exFAT** | 支持（`RECORDED_RUN` / `HEURISTIC`） | 支持 | 支持 | 支持 | 选择性安全修复 | 支持（扩容与缩容） | 支持 | 支持 | 支持 |
| **NTFS** | 支持（`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`） | 支持 | 支持 | 支持 | 选择性安全修复 | 支持（扩容与缩容） | 支持 | 支持 | 支持（含 `$UsnJrnl`） |
| **HFS+ / HFSX** | 支持（经日志 `VERIFIED`） | 支持 | 支持 | 支持 | 选择性安全修复 | 支持（扩容与缩容） | — | 支持 | 支持（含日志） |
| **APFS（未加密）** | 支持（`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`） | 支持 | 支持 | 支持 | 拒绝（`APFS_REPAIR_UNSUPPORTED`） | 拒绝（`APFS_RESIZE_UNSUPPORTED`） | — | 拒绝（`FS_WRITE_UNSUPPORTED`） | 拒绝（`APFS_COW_UNSUPPORTED`） |

### 磁盘与取证镜像容器

严格通过魔数自动识别（绝不仅凭文件扩展名）。不包含 GPL 源码，也无额外运行时依赖库。

| 容器 | 只读透明输入 | `image create` 输出 | 备注 |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | 支持 | 支持（`--compress none\|zst\|gzip`、`--split`） | 坏道重试、检查点/断点续传（未压缩且不分卷） |
| **E01 / EWF v1** (`.E01`, `.E02`…) | 支持（单卷与多卷） | 支持（deflate，可选 `--split`/`--segment-size`） | 案件/证物/检查员元数据，MD5 + SHA-1 + SHA-256；拒绝 EWF v2（`EWF_V2_UNSUPPORTED`） |
| **AFF4 v1.0** (`.aff4`, ZIP64) | 支持（ImageStream 与 `aff4:Map`） | 支持（`--compression stored\|deflate\|snappy\|lz4`） | 严格识别 `information.turtle`；拒绝加密容器（`AFF4_ENCRYPTED`） |
| **VHD**（固定 / 动态） | 支持 | — | 拒绝差分盘 |
| **VHDX**（固定 / 动态） | 支持（CRC-32C 校验） | — | 拒绝差分盘与待重放日志 |
| **QCOW / QCOW2** (v1–v3) | 支持（deflate） | — | 拒绝 backing file、加密与 zstd |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | 支持 | — | 拒绝多 extent、父镜像与路径越界 |
| **VDI**（固定 / 动态） | 支持 | — | 纯 Rust 块映射 |
| **DMG** (Apple UDIF) | 支持（raw、zero、zlib、LZFSE） | — | 拒绝加密、ADC、bzip2 与 LZMA |

## 安装与快速上手

从 [Releases 页面](https://github.com/ziozzang/necrofs/releases) 下载对应平台的归档包，校验 `SHA256SUMS` 后解压即可得到单个静态可执行文件。

| 系统 | 归档包 |
|---|---|
| Linux，Intel 或 AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux，ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS，Apple Silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS，Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows，Intel 或 AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

二进制文件未经代码签名：macOS 上请运行 `xattr -d com.apple.quarantine necrofs`；Windows 上请点击“更多信息” → “仍要运行”。若从源码构建（需 Rust 1.100+ 与 C 编译器）：`cargo build --release`。

通过 GitHub Releases 保持最新（替换前自动校验 `SHA256SUMS`）：

```sh
necrofs update --check   # 仅检查是否有新版本
necrofs update           # 下载、校验 SHA-256 并替换二进制
```

交互式命令行运行时每天会在后台静默检查一次更新（离线、管道、`--agent`、TUI 或设置 `NECROFS_NO_UPDATE_CHECK=1` 时自动禁用）。

### 双窗格 TUI 快速上手

读取物理磁盘需要管理员权限（Linux/macOS 使用 `sudo`，Windows 选择“以管理员身份运行”）。读取镜像文件无需提权。

```sh
sudo ./necrofs                       # 打开双窗格界面并选择磁盘
./necrofs tui --source disk.img      # 直接打开磁盘镜像或取证容器
```

1. **选择目标**（左侧：磁盘/镜像，右侧：分区与文件系统区域）。按 **`p`** 打开分区编辑器（**`s`** 调整大小，**`f`** 格式化），**`h`** 查看 S.M.A.R.T. 健康状态，**`k`**/`R` 执行完整性检查/修复，**`g`** 打开镜像与克隆向导，**`U`** 解锁 LUKS/BitLocker（掩码输入密钥），**`D`** 对比旧镜像，或 **`A`** 查看系统取证工件。
2. **扫描**（`F2`）：快速扫描（仅日志）、完整扫描（日志 + 孤立块映射 + 空闲空间），或快速查找指定文件（`--only`）。
3. **检查与复制**：`F3` 预览文本/十六进制；**`i`** 切换取证列（熵值、MIME、标志、SHA-1/MD5）；`F4` 按类型（`存活`/`删除`/`旧版`）、状态、异常标志与 MACB 日期筛选；`F6` 显示删除时间线与证据；空格键标记文件；**`P`** 将宿主文件写入 FAT16/32、exFAT、Ext2/3/4、NTFS 或 HFS+/HFSX（受写入门控保护）。
4. **恢复**（`F5`）：将标记文件写入另一块磁盘（`files/`、`files_partial/`、`manifest.json`）。

按 `F1` 查看全部快捷键（每个功能键都有字母等价键及 `Esc` + 数字回退方式）。界面跟随系统语言，支持 8 种语言（`--lang en|ko|zh|ja|fr|de|pt|es` 覆盖，**`L`** 循环切换并显示当前语言名称）；报告与恢复文件在所有语言下完全一致。

| 选择目标 | 时间线与证据 |
|---|---|
| ![磁盘及其上的区域](docs/images/target.png) | ![按顺序排列的删除记录与单个文件的历史](docs/images/timeline.png) |

## 模式 1 — 只读恢复与免挂载文件复制

此模式下的所有命令都严格以 **`O_RDONLY`** 打开 `--source`。对物理磁盘（`/dev/sdb`、`/dev/rdisk4`、`\\.\PhysicalDrive1`）、原始 `.img`、虚拟机容器、`.E01` 和 `.aff4` 均适用。

```sh
# 发现磁盘以及内部分区/文件系统签名（即使分区表已丢失）
necrofs devices                                                   # 仅列 USB 设备可加 --usb
necrofs devices --source /dev/sdb                                 # 列出分区、文件系统和 container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# 快速定向救援（同时包含存活与已删除文件，跳过全盘哈希和空闲空间雕刻；--catalog 可选）
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# 仅日志快速扫描（秒级）与完整扫描（中断或断开后可续传，退出码 23）
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# 直接导出为归档包（流式写入文件、manifest.json、recovery.log 和 SHA256SUMS — 不在宿主留下零散文件）
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # 也支持 .tar.gz、.tar

# 只读就绪检查、代理计划以及 Linux Ext4 镜像/块设备导出
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **统一的生命周期词汇**：`LIVE`（`engine:live`、`status:LIVE`）、`DELETED` 与 `PREV_VERSION` 并列展示。完整文件写入 `files/`，部分或未验证文件写入 `files_partial/`，每个文件的状态、字节区间与 SHA-256 均记录在 `manifest.json` 中。
- **各文件系统的如实说明**：
  - **Ext2/3/4**：在内存中重放 JBD2 日志（当块、大小与分配位图一致时标为 `VERIFIED`）；孤立块映射与空闲空间雕刻补全缺口（默认上限 4,096 个推断文件 / 1 GiB，可通过 `--max-inferred-files` / `--max-inferred-bytes` 提高）。
  - **XFS (v4 / v5 CRC32C)**：分配组 B+ 树（`IABT`/`FIBT`）、v2/v3 inode、local/extent/BMAP 分叉、v2/v3 目录、扩展属性及环形日志解析（`0xFEEDBABA`）；只读 `check` 拒绝修复（`XFS_REPAIR_UNSUPPORTED`）。
  - **Btrfs（单设备）**：超级块镜像（64 KiB / 64 MiB / 256 GiB）、CoW B 树、chunk/stripe 映射、快照/子卷、孤立叶节点以及 inline/zlib/LZO/zstd extent；缺失设备、RAID5/6/10 与未校验算法会如实告警；只读 `check` 拒绝修复（`BTRFS_REPAIR_UNSUPPORTED`）。
  - **F2FS**：双检查点（`CP_UMOUNT_FLAG`、`CP_ERROR_FLAG`、`CP_FSCK_FLAG`）、NAT/SIT 位图、节点/内联/直接/间接布局、孤立节点扫描及如实的 `fscrypt` 警告（`F2FS_ENCRYPTED`）；只读 `check` 拒绝修复（`F2FS_REPAIR_UNSUPPORTED`）。
  - **OpenZFS**：单 vdev / 单成员镜像 vdev 标签（L0–L3）、XDR `nvlist`、uberblock 环、快照与检查点、MicroZAP/FatZAP、SA 与传统 znode MACB 时间戳、Fletcher-4/SHA-256 校验与 LZ4/gzip/zstd；只读 `check` 拒绝修复（`ZFS_REPAIR_UNSUPPORTED`）。
  - **ISO 9660（Joliet / Rock Ridge）、UDF 2.60 与 SquashFS v4.0**：只读光盘与压缩卷（仅存活文件；SquashFS 支持 gzip/LZ4/zstd）；拒绝修复（`READONLY_FS_REPAIR_UNSUPPORTED`）。
  - **FAT12/16/32 与 exFAT**：没有日志也没有删除时间，因此已删除文件绝不标为 `VERIFIED`（仅标为 `RECORDED_RUN` 或 `HEURISTIC`，簇被复用时标注 `reused_by`）。自动对比 FAT1/FAT2 以及 exFAT 备份引导区。
  - **HFS+ / HFSX**：分配文件、Catalog/Extents Overflow B 树、UTF-16BE 名称（Linux/Windows 自动执行 NFD→NFC）、资源分叉、硬链接及完整环形日志（数据完整且未分配时标为 `VERIFIED`）。
  - **APFS（未加密）**：经 Fletcher-64 校验的 `NXSB`/`APSB`、克隆（`CLONED_EXTENT`）、`decmpfs`（zlib/LZVN/LZFSE），以及三个如实等级：`SNAPSHOT`（`engine:snapshot`）、`CHECKPOINT`（`engine:checkpoint`）与 `MAPPED_ORPHAN`（`engine:orphan`）。加密 APFS 如实报告 `ENCRYPTED_APFS`。
  - **NTFS**：`$MFT`（含碎片化的 `$MFT` 与 `$MFTMirr`）、USA 修复、`$ATTRIBUTE_LIST`、UTF-16LE 名称、稀疏区段、纯 Rust LZNT1、命名 ADS（`file:stream`）、`$UsnJrnl:$J`（V2/V3）删除时间与 `$LogFile` 头部。等级包括：`MFT_RESIDENT`、`RECORDED_RUN`、`HEURISTIC`、`PARTIAL`、`TRIMMED_SUSPECT`。BitLocker/EFS 如实报告，不做猜测。

## 模式 2 — 专业取证与完整性检查

### 恢复前 S.M.A.R.T. 健康与硬件身份检查（`necrofs smart`）

无需调用 `smartctl` 即可直接检查 NVMe/ATA 驱动器健康状态（严格只读，写入 0 字节，允许在 `--agent` 模式下运行）：

```sh
necrofs devices --smart                                  # 为物理磁盘附加 S.M.A.R.T. 摘要
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / 经 SAT-4 的 ATA
necrofs smart --source disk.img --json                   # 如实返回 NOT_A_PHYSICAL_DISK
```

故障风险盘会被标记为 `CRITICAL_IMAGING_RECOMMENDED`，并建议在扫描前立即制作镜像。

### 内置跨平台检查器（`necrofs check`）

默认严格只读地检查 GPT/MBR 分区表与全部 12 大文件系统系列（包括虚拟/取证容器内部）：

```sh
necrofs check --source disk.E01 --json                                 # 只读（写入 0 字节）
necrofs check --source disk.img --partition 1 --repair --dry-run       # 预览安全修复项
necrofs check --source disk.img --repair --out-image repaired.img      # 保持 --source 为 O_RDONLY
```

选择性 `--repair` 处理安全修复（备份超级块/引导区/GPT 恢复、FAT1→FAT2 同步、校验和/FSInfo 重算、干净孤立位图回收）。交叉链接块、脏日志/NTFS `$LogFile`、损坏的 B 树及 APFS（`APFS_REPAIR_UNSUPPORTED`）会被如实拒绝，并引导先只读运行 `dump`，再使用系统原生 `fsck`/`chkdsk`/`diskutil`。

### 多哈希、MACB 筛选、异常检测、grep 与 bodyfile

每次 `scan`、`filter` 和 `dump` 都在单次读取中同时计算 **SHA-256、SHA-1、MD5**、**香农熵** 与基于魔数的 **MIME 类型**，不增加额外磁盘读取：

```sh
# 哈希集 IOC 匹配与已知安全白名单排除
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# 流式内容搜索（可选忽略大小写）
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# MACB + atime 筛选与取证异常标志（TIMESTOMP_SUSPECT、HIGH_ENTROPY_MISMATCH、EXT_MIME_MISMATCH）
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Sleuth Kit 11 字段 mactime bodyfile 与 MACB CSV 时间线
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### 取证采集与镜像（`necrofs image`）

```sh
# 带坏道映射与检查点/断点续传的原始镜像备份
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# 实时流式 zstd 或 gzip 压缩 + 分卷（同时记录 raw_sha256 与 compressed_sha256）
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# 类 Norton Ghost 智能镜像（在健康且受支持的文件系统上跳过未分配空闲块）
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# E01 (EWF v1) 多分卷取证镜像（附带案件元数据）
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "USB drive"

# AFF4 v1.0 ZIP64 取证镜像（stored、deflate、snappy 或 lz4）
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# 将原始镜像或容器恢复到未挂载的非系统目标（默认回读校验 SHA-256）
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# 直接智能磁盘/分区克隆（自动扩展、安全分阶段自动缩小、重新生成 GPT GUID）
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# 将原始/压缩镜像直接流式输出到 stdout（无需本地暂存空间；--meta 保存 JSON）
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### 双镜像对比、系统痕迹、雕刻、YARA-lite、报告、解锁与 HTTP 服务

以下操作全部严格只读（写入 0 字节；允许在 `--agent` 模式下运行）：

```sh
# 跨全部 12 大文件系统系列对比两个镜像（标记勒索软件可疑行为，可选 --blocks）
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# 提取操作系统痕迹（SQLite 已删除行、.lnk、.pf、.evtx、注册表配置单元、Zone.Identifier、quarantine）
necrofs artifacts --source disk.img --partition 1 --kind all --json

# 通用未分配空间文件雕刻（14+ 格式；位图干净时跳过已分配区域）
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# 零外部依赖 YARA-lite 规则匹配（覆盖全部 12 大文件系统系列）
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# 单文件离线 HTML / Markdown 取证报告（仅内联 CSS，无外部 CDN/JS/字体）
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# 仅使用用户提供的密钥读取加密/堆叠卷（LUKS1/2、BitLocker、LVM2、mdadm RAID0/1/5）
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# 将磁盘/镜像/容器以只读 HTTP/1.1 字节范围方式提供服务（写入请求返回 405）
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# 带认证请求头直接从远程 HTTP/HTTPS 字节范围镜像检查或恢复
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 可视化扇区图、元数据编辑器、TUI 救援工作流与扩展工具互操作

- **可视化 2D 扇区图与 Hex+ASCII 检查器（`necrofs map`、TUI `M`）**：Norton Disk Doctor 风格只读分布图（`Bad > Metadata > Journal > Deleted > Used > Free`），支持缩放、救援 mapfile 叠加与带头部注释的 16 字节 Hex+ASCII 转储（允许 `--agent`）。
- **免挂载卷与分区元数据编辑器（`necrofs meta show|set`、TUI `E`）**：支持 Ext2/3/4、FAT16/32、exFAT、NTFS、HFS+/HFSX、XFS v4/v5 及 GPT/MBR 的卷标、UUID/序列号、GPT/MBR 标识与脏标志编辑并维护校验和与备份。默认空运行，支持 `--shadow-overlay`/`--out-image`，就地写入需人工确认标志与 `NFOVL001` 回滚备份（`kernel_notified: false`）。
- **TUI 救援与快速检索（8 种语言）**：`g`（导出为磁盘镜像 / 克隆）新增多遍坏扇区救援向导；`F5` 可直接导出到新格式化的 GPT `.img`（FAT32/exFAT/Ext4/NTFS）；`O` 快速定向查找文件（CLI `scan --stop-after <COUNT>`）；`B` 只读启动诊断；菜单支持小终端滚动裁剪。
- **真实 OS 工具互操作扩展**：覆盖 ISO 9660（`xorriso` Joliet/Rock Ridge，修复共享 LBA 空文件）、SquashFS v4、UDF、macOS APFS（`hdiutil` UDRW/UDZO，修复 `0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks`）及 OpenZFS（条件跳过）。

### v1.1.0 深度恢复、坏扇区救援、启动修复与影子覆盖层

- **写时复制影子修复覆盖层（`NFOVL001`）**：在 `check --repair`、`part` 写入子命令、`fs put|mkdir|rm` 及 `boot repair` 上通过 `--shadow-overlay <PATH>` 将修改写入独立覆盖层，保持 `--source` 始终 `O_RDONLY`；所有读取命令（含 `boot check`）支持 `--overlay <PATH>` 透明预览。`necrofs overlay inspect|apply|rollback` 默认演练并保存可逆 `.nfovlbak` 回滚备份，校验源盘指纹（`OVERLAY_SOURCE_MISMATCH`）。
- **文件系统感知坏扇区多阶段救援镜像（`necrofs image rescue`）**：兼容 `ddrescue` 映射文件（`--resume` 零重复读取），支持元数据与现存文件优先提取及四阶段复制（快速/刮取/分段/重试）。
- **免挂载 Windows/Linux 启动诊断与安全离线修复（`necrofs boot check|repair`）**：校验 UEFI ESP PE 二进制、Windows BCD `regf` GUID/MBR、Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID 及 MBR 活动/保护标志；默认演练、`.nfpart` 备份、`--out-image`/`--shadow-overlay`，仅写盘不通知内核（`kernel_notified: false`）。
- **自动备份头回退、Btrfs/F2FS 回滚与碎片雕刻**：支持 FAT32/exFAT/NTFS 备份 VBR、HFS+/HFSX 备用卷头、XFS AG1 备份超级块、Btrfs `super_roots[4]` 回滚、F2FS 双检查点回退，以及 `necrofs carve --fragmented`（PNG、SQLite、JPEG）。
- **NTFS 大目录 B 树写入**：支持 `$INDEX_ALLOCATION` 升级、高度 ≥ 2 分裂及 `fs rm` 再平衡（通过真实 `mkntfs` 85 文件压力测试）。
- **实时流式扫描与速度迷你图**：TUI 支持扫描中浏览、预览和导出（导出时自动暂停），底部进度栏提供 `▁▂▃▄▅▆▇█` 速度曲线、MiB/s、块位置与块大小、已用时间/ETA 及 `z` 暂停/`Z` 停止（全部 8 种语言）。CLI `scan --stream` 输出基于 SQLite WAL 增量提交的 NDJSON 事件。

## 作为 Rust 库 crate 使用

禁用默认特性（`cli`、`tui`、`update`），即可在不引入 `clap`、`crossterm`、`unicode-width` 或 `ureq` 的情况下嵌入轻量核心引擎：

```toml
[dependencies]
necrofs = { version = "1.2.0", default-features = false }
```

```rust
use necrofs::{
    disk::probe_disk,
    forensics::{compute_hashes, detect_mime},
    scan::{ScanOptions, scan_image},
    smart::decode_nvme_smart,
};

let summary = probe_disk("disk.img")?;
let report = scan_image("disk.img", &ScanOptions { partition: Some(1), ..Default::default() })?;
let digest = compute_hashes(b"%PDF-1.7 sample");
assert_eq!(detect_mime(b"%PDF-1.7"), Some("application/pdf"));
// 离线 S.M.A.R.T. 解码：decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

可选特性开关：`cli`（`dep:clap`）、`tui`（`cli`、`dep:crossterm`、`dep:unicode-width`）、`update`（`dep:ureq`）；`default = ["cli", "tui", "update"]`。公开门面模块：`disk`、`scan`（`catalog`、`filters`）、`extract`（`filters`、`verify`）、`check`、`forensics`、`smart`、`part`、`part_resize`、`image`、`diff`、`artifacts`，以及 `BlockReader`、`Error` 和 `Result`。

## 通过 C 或 Python 调用（`ffi/`、`python/`）

工作区成员 `ffi/`（`necrofs-ffi`）以精简的 C ABI 封装只读库：每个函数接收源路径与可选 JSON 选项对象，返回 JSON 文档。执行 `cargo build --release -p necrofs-ffi` 会在 `target/release/` 生成 `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` 以及静态库 `libnecrofs_ffi.a` / `necrofs_ffi.lib`。手写头文件 [`ffi/include/necrofs.h`](ffi/include/necrofs.h) 说明了所有权规则：返回值须用 `necrofs_string_free` 释放，`necrofs_last_error()` 以 `{"code", "message"}` 返回当前线程的最近错误，任何 Rust panic 都不会跨越 ABI 边界。仅导出只读操作（`probe`、`scan`、导出到独立存储的 `extract`、`check`、`smart_decode`、`hash_file`）。

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

Python 包 [`python/necrofs`](python/README.md) 通过 `ctypes` 加载共享库（从 `$NECROFS_LIB` 或包目录查找），返回普通字典并在失败时抛出 `necrofs.NecrofsError`：

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # 每个文件均经过回读与 SHA-256 校验
```

`cargo test -p necrofs-ffi`（或 `cargo test --workspace`）会运行 Rust C-ABI 测试、用系统 `cc` 将 C 冒烟程序链接到静态库，并使用 pytest 或 unittest 在合成 FAT32 与 Ext4 镜像上运行 `python/tests`。

## 模式 3 — 分区工具（`necrofs part` 与 TUI `p`）

通过 CLI（`necrofs part ...`）或 TUI（在目标界面按 **`p`**，按 **`s`** 调整大小）管理 GPT/MBR 分区表，并在原始磁盘或原始 `.img` 文件上执行离线分区 + 文件系统调整大小。

```sh
# 只读查看、签名恢复与 dry-run 预览（写入 0 字节）
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# 离线分区 + 文件系统调整大小（安全的缩容/扩容顺序；--out-image 保持 --source 为 O_RDONLY）
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# 纯 Rust 分区格式化（FAT16/32、exFAT、Ext4、NTFS；默认 dry-run）
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# 备份与精确逐字节回滚（带 SHA-256 校验的 .nfpart 文件）
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- 子命令：`list`、`init`、`add`、`delete`、`edit`、`grow`、`resize`、`format`、`repair`、`recover`、`backup`、`restore-backup`。
- **安全顺序与仅写磁盘**：缩容会先迁移尾部数据并同步文件系统，**再**缩小分区边界；扩容会先扩大边界并同步，**再**扩展文件系统。写入仅落盘到磁盘/镜像扇区（`sync_all()`、`kernel_notified: false` — 不调用 `BLKPG`、`BLKRRPART` 或 `IOCTL_DISK_UPDATE_PROPERTIES`）。如需操作系统识别新布局，请重新接入或运行 `partprobe`。
- 写入前自动生成 `.nfpart` 备份（除非指定 `--no-backup`）。拒绝容器（`READONLY_CONTAINER`）、脏文件系统（`DIRTY_FILESYSTEM`）、空间不足（`INSUFFICIENT_SPACE`）、重叠（`OVERLAPPING_PARTITION`）、加密卷（`ENCRYPTED_FILESYSTEM`）以及 APFS（`APFS_RESIZE_UNSUPPORTED`）。

## 模式 4 — 显式写入门控操作

所有常规检查与恢复命令均保持严格 `O_RDONLY`。任何可能修改磁盘字节的命令都需要显式确认门控：

```sh
# 免挂载文件复制、创建目录与删除（FAT16/32、exFAT、Ext2/3/4、NTFS、HFS+/HFSX）
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# 选择性清零匹配文件的数据、元数据槽与日志记录
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### 统一安全门控表

| 命令 | 默认模式 | 副本模式（保持 `--source` `O_RDONLY`） | 原地写入确认参数 | `--agent` 原地写入 | 已挂载 / 系统磁盘 | 容器 |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | 只读 (0 B) | — | — | 允许（只读） | 只读查询 | 返回 `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | 只读 (0 B) | — | — | 允许（只读） | 只读挂载安全 | 允许（只读，含远程 HTTP） |
| `serve` | 只读 HTTP/1.1（写入 `405`） | — | — | 允许（只读） | 只读挂载安全 | 只读提供；非回环地址须认证或 `--allow-unauthenticated` |
| `check`（无 `--repair`） | 只读 (0 B) | — | — | 允许（只读） | 只读挂载会告警 | 允许（只读，含远程 HTTP） |
| `check --repair` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝（退出 22） | 拒绝（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝（退出 22） | 拒绝（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `part`（修改）/ `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE`（`resize`） | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝（退出 22） | 拒绝（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝（退出 22） | 拒绝（仅限原始格式；远程退出 22） |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝目标（退出 22） | 作为源时只读解包 |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <EXACT_TARGET>` | 拒绝（退出 22，`HUMAN_REQUIRED`） | 拒绝目标（退出 22） | 作为源时只读解包；目标拒绝（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |

## 诚实说明能力边界

- 无法恢复已被原地覆盖或经 SSD TRIM 擦除的数据。由于 FTL 磨损均衡，SSD/NVMe/U 盘上的逻辑清零（`wipe`）无法保证物理存储单元被彻底擦除（`SSD_WEAR_LEVELING_CAVEAT`）。
- 在没有用户提供的口令、主密钥或 48 位 BitLocker 恢复密码时，无法解锁加密卷（`UNLOCK_FAILED`，退出码 20）。不支持旧版 BitLocker AES-CBC/Elephant、无恢复保护器的纯 TPM 卷、EFS、FileVault 以及绑定硬件的 Apple Silicon 加密 APFS。
- 无法读取 LVM2 thin pool、RAID6/10、加密或多 vdev ZFS RAID-Z 池（`ZFS_ENCRYPTED`、`ZFS_MISSING_VDEV`），或受支持的 12 大文件系统系列（Ext2/3/4、XFS、Btrfs、F2FS、OpenZFS、ISO 9660、UDF 2.60、SquashFS v4.0、FAT12/16/32、exFAT、NTFS、HFS+/HFSX 和未加密 APFS）之外的文件系统。远程 HTTP/HTTPS 源严格只读（`REMOTE_SOURCE_READONLY`，退出码 22），目前也不支持在远程 URL 上叠加卷管理器解锁。
- 无法读取 EWF v2（`.Ex01`，`EWF_V2_UNSUPPORTED`）、加密 AFF4（`AFF4_ENCRYPTED`）、差分/backing-file/加密虚拟机容器或 zstd 压缩的 QCOW2。
- 无法对 APFS 执行原地修复、调整大小、免挂载写入或选择性清零；XFS、Btrfs、F2FS、OpenZFS、ISO 9660、UDF 与 SquashFS v4 严格只读（`XFS_REPAIR_UNSUPPORTED`、`BTRFS_REPAIR_UNSUPPORTED`、`F2FS_REPAIR_UNSUPPORTED`、`ZFS_REPAIR_UNSUPPORTED`、`READONLY_FS_REPAIR_UNSUPPORTED`）；免挂载 `fs` 写入覆盖 FAT16/32、exFAT、Ext2/3/4、NTFS 和 HFS+/HFSX（APFS 与 FAT12 返回 `FS_WRITE_UNSUPPORTED`；BitLocker 返回 `BITLOCKER_ENCRYPTED`）。
- 单设备 Btrfs 无法重建 RAID5/6/10 或缺失设备（`BTRFS_RAID_UNSUPPORTED`、`BTRFS_MISSING_DEVICE`）；F2FS 无法解密 `fscrypt` 文件（`F2FS_ENCRYPTED`）；拦截透传命令的 USB S.M.A.R.T. 桥接芯片会返回 `SMART_UNSUPPORTED_BY_BRIDGE`。
- NTFS `$LogFile` 的完整 redo/undo 重放缺乏公开文档，工具不会尝试；FAT/exFAT 文件绝不标记为 `VERIFIED` 且不含删除时间戳。
- 将恢复的文件导出到新的 Ext 镜像或块设备（`dump --target-kind image|block`）需要 Linux `mke2fs`/`debugfs`（文件夹和 `--archive` 导出在所有系统上均可用）。
- **测试范围**：
  - **已通过真实 OS 工具互操作验证**（`tests/os_interop.rs`，Ubuntu 与 macOS CI `interop` 任务，无挂载 / 无 `/dev` / 无 `sudo`）：Ext2/3/4（`e2fsprogs`）、FAT16/32（`dosfstools`）、exFAT（`exfatprogs`）、NTFS（`ntfs-3g`）、XFS（`xfsprogs`）、Btrfs（`btrfs-progs`）、F2FS（`f2fs-tools`）、VHD/VHDX/QCOW2/VMDK（`qemu-utils`）、macOS HFS+ 与 `UDRW`/`UDZO`/`ULFO` DMG（`hdiutil`），以及经 `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix` 验证的 `part format`。
  - **仅规范合成镜像验证（尚未经过真实 OS 工具）**：OpenZFS、ISO 9660、UDF 2.60、SquashFS v4.0（尚未对照 `zpool`、`genisoimage`、`mkudffs` 或 `mksquashfs` 产物）、S.M.A.R.T. 物理查询、加密/堆叠卷（`lvm2`/`mdadm`/`cryptsetup`/BitLocker）、物理 USB/NVMe/SATA 驱动器以及原生 Windows `chkdsk`。可能时请始终在镜像副本上操作。

## 文档索引

| 文档 | 说明 |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | 完整的功能、数据结构、容器与安全规范 |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | 磁盘布局参考（Ext、XFS、Btrfs、F2FS、FAT/exFAT、HFS+/HFSX、APFS、NTFS、VM 与 E01/AFF4 容器、GPT/MBR/`.nfpart`） |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | 按时间顺序记录的架构决策（`D1`–`D165`） |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | 测试策略、样本与验证套件 |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Linux、macOS 与 Windows 内部实现与设备检查矩阵 |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | 各阶段验证证据与测试日志 |
| [CHANGELOG.md](CHANGELOG.md) | 版本发布历史（`0.2.0`–`1.2.0`） |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | 内置手册（`necrofs agent-guide`）：工作流、安全、退出码、筛选器、引擎、输出、限制、排障 |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | v0.2 历史设计评审（保留作来源记录） |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | 仓库贡献指南 |

SQLite 已静态编译内置（`rusqlite` bundled），因此构建只需 Rust 和 C 编译器。在任意系统上运行 `cargo test --test portable` 即可执行可移植测试流程；完整 Linux 测试套件（`cargo test`）还会用到 Python 3.11+、zstd 与 e2fsprogs。
