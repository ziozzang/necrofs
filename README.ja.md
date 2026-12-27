# necrofs

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh.md) · **日本語** · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt.md) · [Español](README.es.md)

クロスプラットフォーム対応・マウント不要のディスク復元、フォレンジック分析、S.M.A.R.T. 健全性診断、スマートイメージング／クローン、2 イメージ差分比較、OS アーティファクト抽出、汎用未割当カービング、YARA-lite ルール照合、オフライン HTML/Markdown レポート、暗号化ボリュームの復号（ユーザー提供の鍵のみ）、整合性チェック、純 Rust パーティションフォーマット、読取専用 HTTP 証拠サーバを提供するツールです。単一の静的バイナリ、組み込み可能な Rust ライブラリクレート、**および** C／Python バインディングとして提供されます。物理ドライブ、生 `.img` ファイル、仮想ディスクコンテナ（`.vhd`、`.vhdx`、`.qcow2`、`.vmdk`、`.vdi`、`.dmg`）、フォレンジックイメージ（`.E01`、`.aff4`）、リモート HTTP/HTTPS バイトレインジ URL を、Linux・macOS・Windows 上でカーネルマウントを一切行わずに**既定で読み取り専用**で直接読み込みます。

![左側が削除済みファイル、右側が復元先フォルダ](docs/images/files.png)

> **まず最初に：対象ディスクの使用を止めてください。** 書き込みが行われるたびに、削除済みデータが永久に上書きされる恐れがあります。ドライブをアンマウントし、復元したファイルは別のディスクに保存してください。

## ランサムウェア被害やディスク障害に遭った場合

電源を切り、影響を受けたドライブを起動したりマウントしたり**せず**、別のマシンから厳密な読み取り専用で調査してください。

- **痕跡が消える前に削除済み原本を回収**: 多くのランサムウェアは暗号化コピーを新規ファイルとして書き出してから元ファイルを削除するか、被害前のスナップショットやジャーナル履歴を残します。マウントせずに生バイトを読み取るため、起動やマウントによるジャーナル再実行の前に **Ext3/Ext4 JBD2 ジャーナル**、**APFS スナップショット／チェックポイント**、**HFS+ リングジャーナル**、**NTFS `$MFT` / `$UsnJrnl`**、**FAT/exFAT ディレクトリ項目**から削除済み原本を復元できます。
- **マウント不要のクロス OS 救出**: 起動不能なドライブ、別 OS の USB メモリ、仮想マシンディスク、フォレンジックコンテナから、Linux Ext・macOS HFS+/APFS（Linux・Windows ではハングル NFD→NFC 自動合成付き）・Windows NTFS・FAT/exFAT の生存および削除済みファイルをどの OS からでも直接取り出せます。
- **単一静的バイナリと Rust ライブラリで対応工程を一貫処理**: まず S.M.A.R.T. 健全性を確認し（`necrofs smart` / `devices --smart`）、故障気味のドライブを生イメージ（任意で `--used-only`・`.zst`/`.gz`・分割）・E01・AFF4 へ退避し、スマート直接クローン（`necrofs clone`）、マルチハッシュ／IOC・MACB 時系列・Sleuth Kit bodyfile によるトリアージ、整合性チェック、パーティションの復旧やサイズ変更、明示的に許可した場合のみの厳格なゲート付きマウント不要書き込みや選択ゼロ埋めまで実行できます。

## 機能マトリクス

### ファイルシステム（12 系統）

| ファイルシステム | 読取専用スキャン・復元 | 生存ファイルコピー | 指定 `--only` | `check`（読取専用） | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | 対応（JBD2 経由 `VERIFIED`） | 対応 | 対応 | 対応 | 選択的安全修復 | 対応（拡張・縮小） | Ext4 | 対応 | 対応（JBD2 含む） |
| **XFS (v4 / v5 CRC32C)** | 対応（AGI/ログ経由 `RECORDED_RUN` / `HEURISTIC`） | 対応 | 対応 | 対応 | 拒否（`XFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **Btrfs（単一デバイス）** | 対応（スナップショット・孤立・zlib/LZO/zstd） | 対応 | 対応 | 対応 | 拒否（`BTRFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **F2FS** | 対応（二重チェックポイント・NAT/SIT・孤立） | 対応 | 対応 | 対応 | 拒否（`F2FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **OpenZFS（単一 vdev / ミラー）** | 対応（スナップショット・チェックポイント・LZ4/gzip/zstd） | 対応 | 対応 | 対応 | 拒否（`ZFS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **ISO 9660（Joliet / Rock Ridge）** | 対応（生存ファイル） | 対応 | 対応 | 対応 | 拒否（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **UDF 2.60** | 対応（生存ファイル） | 対応 | 対応 | 対応 | 拒否（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **SquashFS v4.0（gzip/LZ4/zstd）** | 対応（生存ファイル） | 対応 | 対応 | 対応 | 拒否（`READONLY_FS_REPAIR_UNSUPPORTED`） | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | 対応（`RECORDED_RUN` / `HEURISTIC`） | 対応 | 対応 | 対応 | 選択的安全修復 | FAT16/32（拡張・縮小） | FAT16/32 | FAT16/32 | 対応 |
| **exFAT** | 対応（`RECORDED_RUN` / `HEURISTIC`） | 対応 | 対応 | 対応 | 選択的安全修復 | 対応（拡張・縮小） | 対応 | 対応 | 対応 |
| **NTFS** | 対応（`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`） | 対応 | 対応 | 対応 | 選択的安全修復 | 対応（拡張・縮小） | 対応 | 対応 | 対応（`$UsnJrnl` 含む） |
| **HFS+ / HFSX** | 対応（ジャーナル経由 `VERIFIED`） | 対応 | 対応 | 対応 | 選択的安全修復 | 対応（拡張・縮小） | — | 対応 | 対応（ジャーナル含む） |
| **APFS（非暗号化）** | 対応（`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`） | 対応 | 対応 | 対応 | 拒否（`APFS_REPAIR_UNSUPPORTED`） | 拒否（`APFS_RESIZE_UNSUPPORTED`） | — | 拒否（`FS_WRITE_UNSUPPORTED`） | 拒否（`APFS_COW_UNSUPPORTED`） |

### ディスク・フォレンジックイメージコンテナ

拡張子のみに頼らず、マジックバイトだけで自動判別します。GPL ソースや追加ランタイムライブラリは一切含みません。

| コンテナ | 読取専用の透過入力 | `image create` 出力 | 備考 |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | 対応 | 対応（`--compress none\|zst\|gzip`、`--split`） | 不良セクタ再試行、チェックポイント／再開（非圧縮・非分割） |
| **E01 / EWF v1** (`.E01`, `.E02`…) | 対応（単一・分割） | 対応（deflate、任意 `--split`/`--segment-size`） | 案件・証拠・調査者メタデータ、MD5 + SHA-1 + SHA-256；EWF v2 拒否（`EWF_V2_UNSUPPORTED`） |
| **AFF4 v1.0** (`.aff4`, ZIP64) | 対応（ImageStream・`aff4:Map`） | 対応（`--compression stored\|deflate\|snappy\|lz4`） | `information.turtle` を厳格判別；暗号化拒否（`AFF4_ENCRYPTED`） |
| **VHD**（固定／動的） | 対応 | — | 差分ディスク拒否 |
| **VHDX**（固定／動的） | 対応（CRC-32C 検証） | — | 差分・未再生ログ拒否 |
| **QCOW / QCOW2** (v1–v3) | 対応（deflate） | — | backing file・暗号化・zstd 拒否 |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | 対応 | — | 複数 extent・親参照・パス逸脱拒否 |
| **VDI**（固定／動的） | 対応 | — | 純 Rust ブロックマップ |
| **DMG** (Apple UDIF) | 対応（raw・zero・zlib・LZFSE） | — | 暗号化・ADC・bzip2・LZMA 拒否 |

## インストールとクイックスタート

[リリースページ](https://github.com/ziozzang/necrofs/releases)から対象プラットフォームのアーカイブをダウンロードし、`SHA256SUMS` を検証して展開すると単一の静的バイナリが得られます。

| OS | アーカイブ |
|---|---|
| Linux（Intel / AMD） | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux（ARM） | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS（Apple Silicon） | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS（Intel） | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows（Intel / AMD） | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

バイナリは未署名です。macOS では `xattr -d com.apple.quarantine necrofs` を実行し、Windows では「詳細情報」→「実行」を選択してください。ソースからビルドする場合（Rust 1.100 以上と C コンパイラが必要）：`cargo build --release`。

GitHub Releases 経由で最新に保てます（置き換え前に `SHA256SUMS` を検証）：

```sh
necrofs update --check   # 更新確認のみ
necrofs update           # ダウンロード・SHA-256 検証・バイナリ置換
```

対話型 CLI 実行時は 1 日 1 回バックグラウンドで静かに更新確認を行います（オフライン・パイプ・`--agent`・TUI・`NECROFS_NO_UPDATE_CHECK=1` では無効）。

### 2 ペイン画面（TUI）クイックスタート

物理ディスクの読み込みには管理者権限（Linux/macOS は `sudo`、Windows は「管理者として実行」）が必要です。イメージファイルは不要です。

```sh
sudo ./necrofs                       # 2 ペイン画面を開きディスクを選択
./necrofs tui --source disk.img      # ディスクイメージやフォレンジックコンテナを直接開く
```

1. **対象選択**（左：ディスク／イメージ、右：パーティション／ファイルシステム領域）。**`p`** でパーティション編集（**`s`** でリサイズ、**`f`** でフォーマット）、**`h`** で S.M.A.R.T. 健全性、**`k`**/`R` で整合性チェック／修復、**`g`** でイメージ作成・クローンウィザード、**`U`** で LUKS/BitLocker 解除（伏字入力）、**`D`** でイメージ比較、**`A`** で OS 成果物を表示します。
2. **スキャン**（`F2`）：クイック（ジャーナルのみ）、フル（ジャーナル＋孤立マップ＋空き領域）、指定ファイル高速検索（`--only`）。
3. **確認とコピー**：`F3` でテキスト／16 進プレビュー、**`i`** でフォレンジック列切替（エントロピー・MIME・フラグ・SHA-1/MD5）、`F4` で種別（`生存`/`削除`/`旧版`）・状態・異常フラグ・MACB 日時によるフィルタ、`F6` で削除時系列と根拠を表示、スペースキーでマーク、**`P`** でホストファイルを FAT16/32・exFAT・Ext2/3/4・NTFS・HFS+/HFSX へコピー（書込ゲート付き）。
4. **復元**（`F5`）：マークしたファイルを別ディスクへ書き出します（`files/`、`files_partial/`、`manifest.json`）。

全キー一覧は `F1` で表示されます（すべての F キーに文字キーおよび `Esc`＋数字の代替操作があります）。UI はシステム言語に従い 8 言語に対応します（`--lang en|ko|zh|ja|fr|de|pt|es` で指定可能、**`L`** で巡回し現在の言語名を表示）；レポートと復元ファイルはどの言語でも同一です。

| 対象選択 | 時系列と根拠 |
|---|---|
| ![ディスクとその中の領域](docs/images/target.png) | ![削除順と単一ファイルの履歴](docs/images/timeline.png) |

## モード 1 — 読取専用復元・マウント不要ファイルコピー

このモードの全コマンドは `--source` を厳密に **`O_RDONLY`** で開きます。物理ディスク（`/dev/sdb`、`/dev/rdisk4`、`\\.\PhysicalDrive1`）、生 `.img`、VM コンテナ、`.E01`、`.aff4` で同様に動作します。

```sh
# ディスクと内部パーティション／ファイルシステム署名を検出（テーブル消失時も対応）
necrofs devices                                                   # USB のみ表示するには --usb
necrofs devices --source /dev/sdb                                 # パーティション・fs・container_info を一覧表示
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# 高速指定救出（生存＋削除済み対象、全容量ハッシュ・空き領域カービング省略；--catalog 任意）
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# ジャーナルのみのクイックスキャン（数秒）とフルスキャン（中断・切断から再開可、終了コード 23）
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# 直接アーカイブ出力（ファイル・manifest.json・recovery.log・SHA256SUMS をストリーム出力）
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # .tar.gz / .tar も可

# 読取専用の事前点検、エージェント計画、Linux Ext4 イメージ／ブロック出力
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **統一ライフサイクル語彙**：`LIVE`（`engine:live`、`status:LIVE`）、`DELETED`、`PREV_VERSION` を並列表示します。完全なファイルは `files/`、一部・未検証のファイルは `files_partial/` に保存され、全ファイルの状態・バイト範囲・SHA-256 は `manifest.json` に記録されます。
- **ファイルシステムごとの誠実な報告**：
  - **Ext2/3/4**：JBD2 ジャーナルをメモリ上で再生します（ブロック・サイズ・割当情報が一致すると `VERIFIED`）。孤立マップと空き領域カービングで不足を補います（既定上限 4,096 推定ファイル／1 GiB、`--max-inferred-files` / `--max-inferred-bytes` で引き上げ可）。
  - **XFS (v4 / v5 CRC32C)**：割当グループ B+ 木（`IABT`/`FIBT`）、v2/v3 inode、local/extent/BMAP フォーク、v2/v3 ディレクトリ、拡張属性、リングログ解析（`0xFEEDBABA`）。読取専用 `check` は修復を拒否します（`XFS_REPAIR_UNSUPPORTED`）。
  - **Btrfs（単一デバイス）**：スーパーブロックミラー（64 KiB / 64 MiB / 256 GiB）、CoW B 木、chunk/stripe マッピング、スナップショット／サブボリューム、孤立リーフ、inline/zlib/LZO/zstd extent。欠損デバイス・RAID5/6/10・未検証チェックサムアルゴリズムは誠実に警告します。`check` は修復を拒否します（`BTRFS_REPAIR_UNSUPPORTED`）。
  - **F2FS**：二重チェックポイント（`CP_UMOUNT_FLAG`・`CP_ERROR_FLAG`・`CP_FSCK_FLAG`）、NAT/SIT ビットマップ、ノード／インライン／直接／間接レイアウト、孤立スキャン、`fscrypt` の誠実な警告（`F2FS_ENCRYPTED`）。`check` は修復を拒否します（`F2FS_REPAIR_UNSUPPORTED`）。
  - **OpenZFS**：単一 vdev／単一メンバーミラーの vdev ラベル（L0–L3）、XDR `nvlist`、uberblock リング、スナップショット＆チェックポイント、MicroZAP/FatZAP、SA／従来 znode の MACB 時刻、Fletcher-4/SHA-256 検証、LZ4/gzip/zstd。`check` は修復を拒否します（`ZFS_REPAIR_UNSUPPORTED`）。
  - **ISO 9660（Joliet / Rock Ridge）・UDF 2.60・SquashFS v4.0**：読取専用の光学・圧縮ボリューム（生存ファイルのみ；SquashFS gzip/LZ4/zstd）；修復拒否（`READONLY_FS_REPAIR_UNSUPPORTED`）。
  - **FAT12/16/32・exFAT**：ジャーナルも削除時刻もないため、削除済みファイルは決して `VERIFIED` になりません（`RECORDED_RUN` または `HEURISTIC`、クラスタ再利用時は `reused_by`）。FAT1/FAT2 および exFAT バックアップブート領域を自動比較します。
  - **HFS+ / HFSX**：Allocation File、Catalog/Extents Overflow B 木、UTF-16BE 名（Linux/Windows では NFD→NFC 変換）、リソースフォーク、ハードリンク、完全なリングジャーナル（無傷かつ未割当なら `VERIFIED`）。
  - **APFS（非暗号化）**：Fletcher-64 検証済み `NXSB`/`APSB`、クローン（`CLONED_EXTENT`）、`decmpfs`（zlib/LZVN/LZFSE）、および 3 段階の誠実な信頼度：`SNAPSHOT`（`engine:snapshot`）、`CHECKPOINT`（`engine:checkpoint`）、`MAPPED_ORPHAN`（`engine:orphan`）。暗号化 APFS は `ENCRYPTED_APFS` として報告します。
  - **NTFS**：`$MFT`（断片化 `$MFT`・`$MFTMirr` を含む）、USA フィックスアップ、`$ATTRIBUTE_LIST`、UTF-16LE 名、スパースラン、純 Rust LZNT1、名前付き ADS（`file:stream`）、`$UsnJrnl:$J`（V2/V3）削除時刻、`$LogFile` ヘッダ。ランク：`MFT_RESIDENT`・`RECORDED_RUN`・`HEURISTIC`・`PARTIAL`・`TRIMMED_SUSPECT`。BitLocker/EFS は推測せず誠実に報告します。

## モード 2 — プロ向けフォレンジック・整合性チェック

### 復元前 S.M.A.R.T. 健全性・ハードウェア情報（`necrofs smart`）

`smartctl` を呼び出さずに NVMe/ATA ドライブの健全性を直接診断します（厳密な読取専用・書込 0 バイト、`--agent` で許可）：

```sh
necrofs devices --smart                                  # 物理ディスク一覧に S.M.A.R.T. 要約を付加
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / SAT-4 経由 ATA
necrofs smart --source disk.img --json                   # 誠実に NOT_A_PHYSICAL_DISK を返却
```

故障兆候のあるドライブは `CRITICAL_IMAGING_RECOMMENDED` として通知し、スキャン前の即時イメージ化を推奨します。

### 内蔵クロスプラットフォーム検査ツール（`necrofs check`）

GPT/MBR パーティションテーブルと全 12 系統のファイルシステムを既定で厳密な読取専用で検査します（仮想・フォレンジックコンテナ内を含む）：

```sh
necrofs check --source disk.E01 --json                                 # 読取専用（書込 0 バイト）
necrofs check --source disk.img --partition 1 --repair --dry-run       # 安全な修復内容をプレビュー
necrofs check --source disk.img --repair --out-image repaired.img      # --source を O_RDONLY のまま維持
```

選択的 `--repair` は安全な修復（バックアップスーパーブロック／ブート／GPT 復元、FAT1→FAT2 同期、チェックサム／FSInfo 再計算、クリーンな孤立ビットマップ回収）を行います。クロスリンクブロック、ダーティなジャーナル／NTFS `$LogFile`、破損 B 木、APFS（`APFS_REPAIR_UNSUPPORTED`）は誠実に拒否し、先に読取専用で `dump` を実行してから OS 純正の `fsck`/`chkdsk`/`diskutil` を使うよう案内します。

### マルチハッシュ・MACB フィルタ・異常検出・grep・bodyfile

すべての `scan`・`filter`・`dump` は追加読込ゼロの 1 パスで **SHA-256・SHA-1・MD5**・**シャノンエントロピー**・マジックバイト **MIME 種別**を算出します：

```sh
# ハッシュセット IOC 一致検出と既知正常ホワイトリスト除外
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# ストリーミング本文検索（大文字小文字無視オプション付き）
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# MACB + atime フィルタとフォレンジック異常フラグ（TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH）
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Sleuth Kit 11 フィールド mactime bodyfile および MACB CSV 時系列
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### フォレンジック取得・イメージング（`necrofs image`）

```sh
# 不良セクタマップとチェックポイント／再開付きの生イメージバックアップ
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# リアルタイム zstd / gzip ストリーム圧縮＋分割（raw_sha256 と compressed_sha256 の両方を記録）
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Norton Ghost 風スマートイメージング（正常な対応ファイルシステム上の未割当空きブロックを省略）
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# 案件メタデータ付き E01 (EWF v1) 分割フォレンジックイメージ
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "USB drive"

# AFF4 v1.0 ZIP64 フォレンジックイメージ（stored / deflate / snappy / lz4）
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# 生イメージやコンテナを未マウントの非システム宛先へ書込（既定で読戻し SHA-256 検証）
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# 直接スマートディスク／パーティションクローン（自動拡張・段階的安全自動縮小・GPT GUID 再生成）
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# 生／圧縮ディスクイメージを stdout へ直接ストリーム出力（一時容量不要、--meta で JSON 保存）
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### 2 イメージ差分比較・OS アーティファクト・カービング・YARA-lite・レポート・復号・HTTP サーバ

以下はすべて厳密な読取専用操作です（書込 0 バイト、`--agent` で許可）：

```sh
# 全 12 系統ファイルシステム対応の 2 イメージ比較（ランサムウェア疑い検出、任意 --blocks）
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# OS アーティファクト抽出（SQLite 削除済み行・.lnk・.pf・.evtx・レジストリハイブ・Zone.Identifier・quarantine）
necrofs artifacts --source disk.img --partition 1 --kind all --json

# 汎用未割当領域カービング（14 形式以上；ビットマップ正常時は割当領域をスキップ）
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# 外部クレートなしの YARA-lite ルール照合（全 12 系統ファイルシステム対応）
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# 単一ファイル完結のオフライン HTML/Markdown レポート（インライン CSS のみ、CDN/JS/フォントなし）
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# ユーザー提供鍵のみによる暗号化／スタックボリューム読込（LUKS1/2・BitLocker・LVM2・mdadm RAID0/1/5）
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# ディスク／イメージ／コンテナを読取専用 HTTP/1.1 バイトレインジで公開（書込要求は 405 拒否）
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# 認証ヘッダ付きリモート HTTP/HTTPS バイトレインジイメージの直接検査・復元
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 視覚セクタマップ・メタデータ編集・TUI 救出ワークフロー・実ツール相互運用拡張

- **視覚 2D セクタマップ＆Hex+ASCII 検査（`necrofs map`、TUI `M`）**: Norton Disk Doctor 風の読み取り専用分布図（`Bad > Metadata > Journal > Deleted > Used > Free`）、ズーム、救出マップファイル重畳、ヘッダ注釈付き 16 バイト Hex+ASCII ダンプ（`--agent` 許可）。
- **マウント不要のボリューム・パーティションメタデータ編集（`necrofs meta show|set`、TUI `E`）**: Ext2/3/4、FAT16/32、exFAT、NTFS、HFS+/HFSX、XFS v4/v5、GPT/MBR のラベル・UUID/シリアル・GPT/MBR ID・ダーティフラグをチェックサムとバックアップを保って編集。既定はドライラン、`--shadow-overlay`/`--out-image` 対応、直接書込は人間承認フラグと `NFOVL001` バックアップ必須（`kernel_notified: false`）。
- **TUI 救出・高速検索（8 言語）**: `g`（ディスクイメージ出力 / クローン）のマルチパス救出ウィザード、`F5` の新規 GPT `.img`（FAT32/exFAT/Ext4/NTFS）直接出力、`O` の高速対象検索（CLI `scan --stop-after <COUNT>`）、`B` の読み取り専用ブート診断、小画面向けスクロールメニュー。
- **実 OS ツール相互運用の拡張**: ISO 9660（`xorriso` Joliet/Rock Ridge、共有 LBA 空ファイル修正）、SquashFS v4、UDF、macOS APFS（`hdiutil` UDRW/UDZO、`0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks` 修正）、OpenZFS（条件付きスキップ）を追加。

### v1.1.0 ディープリカバリ・不良セクタ救出・ブート修復・シャドウオーバーレイ

- **Copy-on-Write シャドウ修復オーバーレイ（`NFOVL001`）**：`check --repair`、`part` 書込系、`fs put|mkdir|rm`、`boot repair` で `--shadow-overlay <PATH>` を使うと `--source` を `O_RDONLY` のまま修復内容を記録でき、`boot check` を含む読取コマンドで `--overlay <PATH>` 透過プレビューが可能です。`necrofs overlay inspect|apply|rollback` はドライラン標準、`.nfovlbak` ロールバックバックアップ、元画像フィンガープリント検証（`OVERLAY_SOURCE_MISMATCH`）を備えます。
- **ファイルシステム認識・多段階不良セクタ救出（`necrofs image rescue`）**：`ddrescue` 互換マップファイル（`--resume` で再読込 0 回）、メタデータ／既存ファイル優先取得、4 段階コピー（高速・スクレープ・分割・リトライ）に対応します。
- **マウント不要の Windows/Linux ブート診断・安全オフライン修復（`necrofs boot check|repair`）**：UEFI ESP PE、Windows BCD `regf` GUID/MBR、Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID、MBR アクティブ／保護フラグを検証・修復します（ドライラン標準、`.nfpart` バックアップ、`--out-image`/`--shadow-overlay`、`kernel_notified: false`）。
- **バックアップヘッダー自動フォールバック・ロールバック・断片化カービング**：FAT32/exFAT/NTFS バックアップ VBR、HFS+/HFSX 代替ボリュームヘッダー、XFS AG1 バックアップスーパーブロック、Btrfs `super_roots[4]` ロールバック、F2FS デュアルチェックポイント切替、`necrofs carve --fragmented`（PNG、SQLite、JPEG）に対応します。
- **NTFS 大規模ディレクトリ B-tree 書込**：`$INDEX_ALLOCATION` 昇格、高さ 2 以上の分割、`fs rm` リバランスを実 `mkntfs` 85 ファイル負荷テストで検証済みです。
- **ライブストリーミングスキャン・速度スパークライン**：TUI でスキャン中も閲覧・プレビュー・復元が可能（復元中は自動一時停止）。下部バーに `▁▂▃▄▅▆▇█` 速度グラフ、MiB/s、ブロック位置・サイズ、経過／ETA、`z` 一時停止／`Z` 停止を 8 言語で表示します。CLI `scan --stream` は SQLite WAL 増分コミットの NDJSON を出力します。

## Rust ライブラリクレートとしての利用

既定フィーチャ（`cli`・`tui`・`update`）を無効化すると、`clap`・`crossterm`・`unicode-width`・`ureq` なしで軽量なコアエンジンのみを組み込めます：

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
// オフライン S.M.A.R.T. デコード：decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

利用可能なフィーチャ：`cli`（`dep:clap`）、`tui`（`cli`, `dep:crossterm`, `dep:unicode-width`）、`update`（`dep:ureq`）；`default = ["cli", "tui", "update"]`。公開ファサードモジュール：`disk`、`scan`（`catalog`, `filters`）、`extract`（`filters`, `verify`）、`check`、`forensics`、`smart`、`part`、`part_resize`、`image`、`diff`、`artifacts`、および `BlockReader`・`Error`・`Result`。

## C または Python からの利用（`ffi/`、`python/`）

ワークスペースメンバー `ffi/`（`necrofs-ffi`）は読取専用ライブラリを小さな C ABI でラップします。各関数はソースパスと任意の JSON オプションを受け取り、JSON 文字列を返します。`cargo build --release -p necrofs-ffi` を実行すると、`target/release/` に共有ライブラリ（`libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll`）と静的ライブラリ（`libnecrofs_ffi.a` / `necrofs_ffi.lib`）が出力されます。手書きヘッダ [`ffi/include/necrofs.h`](ffi/include/necrofs.h) に所有権規約が記載されています。戻り値は `necrofs_string_free` で解放し、`necrofs_last_error()` はスレッドごとの直近エラーを `{"code", "message"}` 形式で返し、Rust のパニックが境界を越えることはありません。エクスポートされるのは読取専用操作のみです（`probe`、`scan`、別ストレージへ出力する `extract`、`check`、`smart_decode`、`hash_file`）。

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

Python パッケージ [`python/necrofs`](python/README.md) は `ctypes` で共有ライブラリを読み込み（`$NECROFS_LIB` またはパッケージディレクトリ）、通常の辞書を返して失敗時には `necrofs.NecrofsError` を送出します：

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # 全ファイルを読み戻して SHA-256 検証済み
```

`cargo test -p necrofs-ffi`（または `cargo test --workspace`）は Rust の C-ABI テスト、システム `cc` による静的ライブラリリンクの C スモークテスト、および合成 FAT32・Ext4 イメージに対する `python/tests`（pytest / unittest）を実行します。

## モード 3 — パーティションツール（`necrofs part` および TUI `p`）

CLI（`necrofs part ...`）または TUI（対象画面で **`p`**、サイズ変更は **`s`**）から GPT/MBR パーティションテーブルを管理し、生ディスク／生 `.img` ファイルのオフラインパーティション＋ファイルシステムサイズ変更を実行できます。

```sh
# 読取専用の表示・署名復旧・ドライラン確認（書込 0 バイト）
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# オフラインパーティション＋ファイルシステムサイズ変更（安全な縮小・拡張順序、--out-image で --source は O_RDONLY）
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# 純 Rust パーティションフォーマット（FAT16/32・exFAT・Ext4・NTFS；既定は dry-run）
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# バックアップとバイト単位の厳密なロールバック（SHA-256 検証付き .nfpart）
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- サブコマンド：`list`、`init`、`add`、`delete`、`edit`、`grow`、`resize`、`format`、`repair`、`recover`、`backup`、`restore-backup`。
- **安全な順序とディスクのみ書込**：縮小時は末尾データを移動してファイルシステムを同期した**後に**パーティション境界を縮め、拡張時は境界を広げて同期した**後に**ファイルシステムを拡張します。書き込みはディスク／イメージのセクタのみへ行われます（`sync_all()`、`kernel_notified: false` — `BLKPG`・`BLKRRPART`・`IOCTL_DISK_UPDATE_PROPERTIES` は発行しません）。OS に新構成を認識させるには再接続するか `partprobe` を実行してください。
- 書込前に自動で `.nfpart` バックアップを保存します（`--no-backup` 指定時を除く）。コンテナ（`READONLY_CONTAINER`）・ダーティなファイルシステム（`DIRTY_FILESYSTEM`）・容量不足（`INSUFFICIENT_SPACE`）・重複（`OVERLAPPING_PARTITION`）・暗号化ボリューム（`ENCRYPTED_FILESYSTEM`）・APFS（`APFS_RESIZE_UNSUPPORTED`）は拒否します。

## モード 4 — 明示的書込ゲート付き操作

通常の検査・復元コマンドはすべて厳密な `O_RDONLY` のままです。ディスク上のバイトを変更しうるコマンドはすべて明示的な確認ゲートを要求します：

```sh
# マウント不要のファイルコピー・フォルダ作成・削除（FAT16/32・exFAT・Ext2/3/4・NTFS・HFS+/HFSX）
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# 一致ファイルのデータ・メタデータスロット・ジャーナル記録の選択ゼロ埋め
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### 統一安全ゲート表

| コマンド | 既定モード | コピーモード（`--source` を `O_RDONLY` 維持） | その場書込の確認オプション | `--agent` その場書込 | マウント済／システムディスク | コンテナ |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | 読取専用 (0 B) | — | — | 許可（読取専用） | 読取専用照会 | `NOT_A_PHYSICAL_DISK` を返却 |
| `diff` / `artifacts` / `carve` / `report` | 読取専用 (0 B) | — | — | 許可（読取専用） | 読取専用マウント可 | 許可（読取専用、リモート HTTP 含） |
| `serve` | 読取専用 HTTP/1.1（書込 `405`） | — | — | 許可（読取専用） | 読取専用マウント可 | 読取専用公開；非ループバックは認証または `--allow-unauthenticated` 必須 |
| `check`（`--repair` なし） | 読取専用 (0 B) | — | — | 許可（読取専用） | 読取専用マウントは警告 | 許可（読取専用、リモート HTTP 含） |
| `check --repair` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒否（終了 22、`HUMAN_REQUIRED`） | 拒否（終了 22） | 拒否（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒否（終了 22、`HUMAN_REQUIRED`） | 拒否（終了 22） | 拒否（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `part`（変更系）/ `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE`（`resize`） | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | 拒否（終了 22、`HUMAN_REQUIRED`） | 拒否（終了 22） | 拒否（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | 拒否（終了 22、`HUMAN_REQUIRED`） | 拒否（終了 22） | 拒否（生形式のみ、リモート終了 22） |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | 拒否（終了 22、`HUMAN_REQUIRED`） | 宛先拒否（終了 22） | 入力元として読取専用展開 |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <EXACT_TARGET>` | 拒否（終了 22、`HUMAN_REQUIRED`） | 宛先拒否（終了 22） | 入力元として読取専用展開；宛先拒否（`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`） |

## 限界と制約の正直な開示

- その場で上書きされたデータや SSD の TRIM で消去されたデータは復元できません。SSD・NVMe・USB フラッシュ上の論理ゼロ埋め（`wipe`）は FTL のウェアレベリングのため物理セルの完全消去を保証しません（`SSD_WEAR_LEVELING_CAVEAT`）。
- ユーザーがパスフレーズ・マスターキー・48 桁 BitLocker 回復パスワードを提供しない限り、暗号化ボリュームは解除できません（`UNLOCK_FAILED`、終了コード 20）。旧式 BitLocker AES-CBC/Elephant、回復プロテクタのない TPM 専用ボリューム、EFS、FileVault、Apple Silicon のハードウェア結合暗号化 APFS は非対応です。
- LVM2 thin pool、RAID6/10、暗号化・複数 vdev の ZFS RAID-Z プール（`ZFS_ENCRYPTED`、`ZFS_MISSING_VDEV`）、および対応 12 系統ファイルシステム（Ext2/3/4・XFS・Btrfs・F2FS・OpenZFS・ISO 9660・UDF 2.60・SquashFS v4.0・FAT12/16/32・exFAT・NTFS・HFS+/HFSX・非暗号化 APFS）以外は読めません。リモート HTTP/HTTPS ソースは厳密な読取専用（`REMOTE_SOURCE_READONLY`、終了コード 22）で、リモート URL 上のボリュームマネージャ復号はまだ未対応です。
- EWF v2（`.Ex01`、`EWF_V2_UNSUPPORTED`）、暗号化 AFF4（`AFF4_ENCRYPTED`）、差分／backing-file／暗号化 VM コンテナ、zstd QCOW2 は読めません。
- APFS のその場修復・サイズ変更・マウント不要書込・選択ゼロ埋めは非対応です。XFS・Btrfs・F2FS・OpenZFS・ISO 9660・UDF・SquashFS v4 は読取専用のみ（`XFS_REPAIR_UNSUPPORTED`・`BTRFS_REPAIR_UNSUPPORTED`・`F2FS_REPAIR_UNSUPPORTED`・`ZFS_REPAIR_UNSUPPORTED`・`READONLY_FS_REPAIR_UNSUPPORTED`）です。マウント不要 `fs` 書込の対象は FAT16/32・exFAT・Ext2/3/4・NTFS・HFS+/HFSX です（APFS と FAT12 は `FS_WRITE_UNSUPPORTED`、BitLocker は `BITLOCKER_ENCRYPTED`）。
- 単一デバイス Btrfs は RAID5/6/10 や欠損デバイスを再構築できません（`BTRFS_RAID_UNSUPPORTED`、`BTRFS_MISSING_DEVICE`）。F2FS は `fscrypt` ファイルを復号できません（`F2FS_ENCRYPTED`）。パススルーを遮断する USB S.M.A.R.T. ブリッジは `SMART_UNSUPPORTED_BY_BRIDGE` を返します。
- NTFS `$LogFile` の完全な redo/undo 再実行は公開仕様がないため試行しません。FAT/exFAT ファイルは決して `VERIFIED` にならず、削除時刻も持ちません。
- 復元ファイルを新しい Ext イメージまたはブロックデバイスへ書き出す機能（`dump --target-kind image|block`）は Linux の `mke2fs`/`debugfs` を必要とします（フォルダおよび `--archive` 出力は全 OS で動作します）。
- **検証範囲**：
  - **実 OS ツールとの相互運用検証済み**（`tests/os_interop.rs`、Ubuntu・macOS CI `interop` ジョブ、マウント／`/dev`／`sudo` なし）：Ext2/3/4（`e2fsprogs`）、FAT16/32（`dosfstools`）、exFAT（`exfatprogs`）、NTFS（`ntfs-3g`）、XFS（`xfsprogs`）、Btrfs（`btrfs-progs`）、F2FS（`f2fs-tools`）、VHD/VHDX/QCOW2/VMDK（`qemu-utils`）、macOS HFS+ および `UDRW`/`UDZO`/`ULFO` DMG（`hdiutil`）、`fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix` で確認した `part format`。
  - **仕様準拠の合成イメージのみ（実 OS ツール未検証）**：OpenZFS・ISO 9660・UDF 2.60・SquashFS v4.0（`zpool`・`genisoimage`・`mkudffs`・`mksquashfs` 生成物は未検証）、実機の S.M.A.R.T. 照会、暗号化・スタックボリューム（`lvm2`/`mdadm`/`cryptsetup`/BitLocker）、物理 USB/NVMe/SATA ドライブ、Windows `chkdsk`。可能な限り常にイメージのコピー上で作業してください。

## ドキュメントマップ

| ドキュメント | 内容 |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | 機能・スキーマ・コンテナ・安全性の完全仕様 |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | ディスク構造リファレンス（Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, VM・E01/AFF4 コンテナ, GPT/MBR/`.nfpart`） |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | 設計判断の記録（`D1`–`D165`） |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | テスト戦略・フィクスチャ・検証スイート |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Linux・macOS・Windows の内部仕様とデバイス確認マトリクス |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | 段階ごとの検証根拠とテストログ |
| [CHANGELOG.md](CHANGELOG.md) | リリース履歴（`0.2.0`–`1.2.0`） |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | 内蔵マニュアル（`necrofs agent-guide`）：手順・安全・終了コード・フィルタ・エンジン・出力・制約・トラブルシューティング |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | 歴史的な v0.2 設計レビュー（来歴保持用） |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | リポジトリ貢献ガイド |

SQLite は静的リンクで内蔵される（`rusqlite` bundled）ため、ビルドに必要なのは Rust と C コンパイラだけです。どの OS でも `cargo test --test portable` でポータブルな流れを確認でき、Linux のフルテスト（`cargo test`）では加えて Python 3.11 以上・zstd・e2fsprogs を使用します。
