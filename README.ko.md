# necrofs

[English](README.md) · **한국어** · [简体中文](README.zh.md) · [日本語](README.ja.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt.md) · [Español](README.es.md)

단일 정적 실행 파일, 임베딩 가능한 Rust 라이브러리 크레이트, **그리고** C·Python 바인딩으로 교차 OS 디스크 복구, 포렌식 분석, S.M.A.R.T. 상태 점검, 스마트 이미징·복제, 두 이미지 비교, OS 아티팩트 추출, 범용 비할당 카빙, YARA-lite 규칙 매칭, 오프라인 HTML/Markdown 보고서, 사용자 키 기반 암호화 볼륨 잠금 해제, 무결성 검사, 순수 Rust 파티션 포맷, 읽기 전용 HTTP 증거 서버를 제공하는 도구다. 물리 디스크, 원시 `.img`, 가상 디스크 컨테이너(`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), 포렌식 이미지(`.E01`, `.aff4`), 원격 HTTP/HTTPS 바이트 범위 URL을 마운트 없이 **기본 읽기 전용**으로 직접 읽으므로 Linux, macOS, Windows 어디서나 운영체제가 파일시스템을 몰라도 쓸 수 있다.

![왼쪽은 지워진 파일, 오른쪽은 복구할 폴더](docs/images/files.ko.png)

> **먼저 그 디스크를 그만 쓴다.** 무엇이든 새로 쓰면 지워진 자료가 영영 덮일 수 있다. 마운트를 풀고, 되살린 파일은 다른 디스크에 저장한다.

## 랜섬웨어 감염이나 불의의 디스크 사고로 파일을 잃었나요?

전원을 끄고 감염·손상된 디스크를 부팅하거나 마운트하지 않은 채, 다른 컴퓨터에서 읽기 전용으로 바로 확인한다.

- **흔적이 덮이기 전에 지워진 원본 회수**: 많은 랜섬웨어는 암호화한 새 파일을 만들고 원본을 삭제하거나, 사고 직전의 스냅샷·저널 기록을 남긴다. 마운트 없이 원시 바이트를 읽으므로, 부팅·마운트로 저널이 재생되기 전에 **Ext3/Ext4 JBD2 저널**, **APFS 스냅샷·체크포인트**, **HFS+ 원형 저널**, **NTFS `$MFT` / `$UsnJrnl`**, **FAT/exFAT 디렉터리 항목**에서 지워진 원본을 꺼낼 수 있다.
- **마운트 없는 교차 OS 긴급 복사**: 부팅되지 않는 디스크, 다른 OS의 USB 메모리, 가상 머신 디스크, 포렌식 컨테이너 안의 Linux Ext, macOS HFS+/APFS(Linux·Windows 한글 NFD→NFC 자동 조합 포함), Windows NTFS, FAT/exFAT 파일을 운영체제에 상관없이 직접 꺼낸다.
- **정적 실행 파일과 Rust 라이브러리 하나로 사고 대응 전 과정 처리**: 먼저 S.M.A.R.T. 상태 점검(`necrofs smart` / `devices --smart`)으로 디스크 수명을 확인하고, 상태가 나쁜 디스크를 raw(선택 `--used-only`, `.zst`/`.gz`, 분할)·E01·AFF4로 뜨거나 스마트 직접 복제(`necrofs clone`)하며, 다중 해시·IOC 대조·MACB 타임라인·Sleuth Kit bodyfile로 분석하고, 무결성을 검사하고, 파티션을 복구·크기 변경하거나, 명시적으로 허가한 경우에만 마운트 없는 파일 쓰기·선택 제로필을 수행한다.

## 기능 요약표

### 파일시스템 (12개 계열)

| 파일시스템 | 읽기 전용 스캔·복구 | 생존 파일 복사 | 지정 `--only` | `check`(읽기 전용) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | 지원(JBD2 `VERIFIED`) | 지원 | 지원 | 지원 | 선택적 안전 복구 | 지원(확장·축소) | Ext4 | 지원 | 지원(JBD2 포함) |
| **XFS (v4 / v5 CRC32C)** | 지원(AGI/로그 `RECORDED_RUN` / `HEURISTIC`) | 지원 | 지원 | 지원 | 거부(`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (단일 장치)** | 지원(스냅샷·고아·zlib/LZO/zstd) | 지원 | 지원 | 지원 | 거부(`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | 지원(이중 체크포인트·NAT/SIT·고아) | 지원 | 지원 | 지원 | 거부(`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS (단일 vdev / 미러)** | 지원(스냅샷·체크포인트·LZ4/gzip/zstd) | 지원 | 지원 | 지원 | 거부(`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660 (Joliet / Rock Ridge)** | 지원(생존 파일) | 지원 | 지원 | 지원 | 거부(`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | 지원(생존 파일) | 지원 | 지원 | 지원 | 거부(`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0 (gzip/LZ4/zstd)** | 지원(생존 파일) | 지원 | 지원 | 지원 | 거부(`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | 지원(`RECORDED_RUN` / `HEURISTIC`) | 지원 | 지원 | 지원 | 선택적 안전 복구 | FAT16/32(확장·축소) | FAT16/32 | FAT16/32 | 지원 |
| **exFAT** | 지원(`RECORDED_RUN` / `HEURISTIC`) | 지원 | 지원 | 지원 | 선택적 안전 복구 | 지원(확장·축소) | 지원 | 지원 | 지원 |
| **NTFS** | 지원(`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | 지원 | 지원 | 지원 | 선택적 안전 복구 | 지원(확장·축소) | 지원 | 지원 | 지원(`$UsnJrnl` 포함) |
| **HFS+ / HFSX** | 지원(저널 `VERIFIED`) | 지원 | 지원 | 지원 | 선택적 안전 복구 | 지원(확장·축소) | — | 지원 | 지원(저널 포함) |
| **APFS (비암호화)** | 지원(`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | 지원 | 지원 | 지원 | 거부(`APFS_REPAIR_UNSUPPORTED`) | 거부(`APFS_RESIZE_UNSUPPORTED`) | — | 거부(`FS_WRITE_UNSUPPORTED`) | 거부(`APFS_COW_UNSUPPORTED`) |

### 디스크·포렌식 이미지 컨테이너

확장자가 아니라 매직 바이트만으로 자동 판별한다. GPL 소스와 추가 런타임 라이브러리를 쓰지 않는다.

| 컨테이너 | 읽기 전용 투명 입력 | `image create` 출력 | 비고 |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | 지원 | 지원(`--compress none\|zst\|gzip`, `--split`) | 배드 섹터 재시도, 체크포인트·이어받기(비압축·비분할) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | 지원(단일·다중 분할) | 지원(deflate, 선택 `--split`/`--segment-size`) | 사건·증거·조사관 메타데이터, MD5·SHA-1·SHA-256; EWF v2 거부(`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | 지원(ImageStream·`aff4:Map`) | 지원(`--compression stored\|deflate\|snappy\|lz4`) | `information.turtle` 엄격 판별; 암호화 거부(`AFF4_ENCRYPTED`) |
| **VHD** (고정/동적) | 지원 | — | 차분 거부 |
| **VHDX** (고정/동적) | 지원(CRC-32C 검증) | — | 차분·로그 재실행 대기 거부 |
| **QCOW / QCOW2** (v1~v3) | 지원(deflate) | — | backing file·암호화·zstd 거부 |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | 지원 | — | 다중 extent·부모 참조·경로 이탈 거부 |
| **VDI** (고정/동적) | 지원 | — | 순수 Rust 블록 지도 |
| **DMG** (Apple UDIF) | 지원(raw·zero·zlib·LZFSE) | — | 암호화·ADC·bzip2·LZMA 거부 |

## 설치와 빠른 시작

[릴리스 페이지](https://github.com/ziozzang/necrofs/releases)에서 자기 운영체제 묶음을 받아 `SHA256SUMS`와 대조하고 풀면 단일 정적 실행 파일 하나가 나온다.

| 운영체제 | 묶음 |
|---|---|
| Linux, 인텔·AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, 애플 실리콘 | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, 인텔 | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, 인텔·AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

서명이 없는 실행 파일이다. macOS에서는 `xattr -d com.apple.quarantine necrofs`, Windows에서는 「추가 정보」 → 「실행」을 선택한다. 직접 빌드하려면 Rust(1.100 이상)와 C 컴파일러로 `cargo build --release`를 실행한다.

GitHub 릴리스에서 바로 갱신할 수 있다(교체 전 `SHA256SUMS` 검증):

```sh
necrofs update --check   # 새 판 확인만 수행
necrofs update           # 내려받아 SHA-256 확인 후 교체
```

대화형 터미널 CLI는 하루 한 번 백그라운드에서 새 판 여부를 확인한다(오프라인·파이프·`--agent`·TUI·`NECROFS_NO_UPDATE_CHECK=1`에서는 생략).

### 두 칸 화면(TUI) 빠른 시작

물리 디스크를 읽으려면 관리자 권한(Linux/macOS `sudo`, Windows 「관리자 권한으로 실행」)이 필요하며 이미지 파일에는 필요 없다.

```sh
sudo ./necrofs                       # 두 칸 화면 열기(디스크 선택)
./necrofs tui --source disk.img      # 디스크 이미지·포렌식 컨테이너 바로 열기
```

1. **대상 고르기**(왼쪽 디스크·이미지, 오른쪽 파티션·파일시스템 구간). **`p`** 키로 파티션 편집기(**`s`** 크기 변경, **`f`** 포맷), **`h`** S.M.A.R.T. 상태 점검, **`k`**/`R` 무결성 검사·안전 복구, **`g`** 이미징·복제 마법사, **`U`** 암호화 볼륨 잠금 해제(마스킹 입력), **`D`** 이미지 비교, **`A`** OS 아티팩트 조회를 연다.
2. **검사**(`F2`): 빠른 검사(저널만), 전체 검사(저널+고아 지도+빈 공간), 지정 파일 빠르게 찾기(`--only`).
3. **살펴보기·복사**: `F3` 글/16진수 미리보기, **`i`** 포렌식 열(엔트로피·MIME·플래그·SHA-1/MD5), `F4` 구분(`생존`/`삭제`/`이전`)·상태·이상 플래그·MACB 날짜 거르기, `F6` 삭제 시간 순서와 근거, 스페이스 표시, **`P`** 호스트 파일을 FAT16/32·exFAT·Ext2/3/4·NTFS·HFS+/HFSX로 복사(쓰기 확인 가드).
4. **복구**(`F5`): 표시한 파일을 다른 디스크에 저장(`files/`, `files_partial/`, `manifest.json`).

`F1`에 모든 키가 나온다(모든 F키에 글자 키·`Esc`+숫자 대체 키 제공). 시스템 언어를 따라 8개 언어로 표시되며(`--lang en|ko|zh|ja|fr|de|pt|es` 지정, **`L`** 키로 순환하며 현재 언어 이름 표시), 보고서와 복구 파일은 어느 언어에서나 동일하다.

| 대상 고르기 | 시간 순서와 근거 |
|---|---|
| ![디스크와 그 안의 구간](docs/images/target.ko.png) | ![삭제 순서와 한 파일의 이력](docs/images/timeline.ko.png) |

## 모드 1 — 읽기 전용 복구·마운트 없는 파일 복사

이 모드의 모든 명령은 `--source`를 철저히 **`O_RDONLY`**로 연다. 물리 디스크(`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), 원시 `.img`, VM 컨테이너, `.E01`, `.aff4`에서 똑같이 동작한다.

```sh
# 디스크와 내부 파티션·파일시스템 서명 탐색(파티션 표가 사라진 디스크 포함)
necrofs devices                                                   # USB만 보려면 --usb
necrofs devices --source /dev/sdb                                 # 파티션·fs·container_info 표시
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# 지정 파일 빠른 복구(생존+삭제, 전체 해시·빈 공간 탐색 생략, --catalog 생략 가능)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /다른디스크/selected

# 저널만 빠른 검사(몇 초) vs 전체 검사(중단·분리 시 같은 명령으로 이어받기, 종료 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /다른디스크/case.sqlite
necrofs filter --source disk.img --catalog /다른디스크/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /다른디스크/case.sqlite --target /다른디스크/recovered

# 단일 아카이브 스트리밍 내보내기(호스트에 낱개 파일을 쓰지 않고 manifest·로그·SHA256SUMS 포함)
necrofs dump --source disk.img --archive /다른디스크/quarantine.tar.zst   # .tar.gz, .tar 지원

# 사전 점검, 에이전트 계획, Linux 전용 Ext4 이미지·블록 내보내기
necrofs doctor --source disk.img --target /다른디스크/recovered
necrofs --agent plan --source disk.img --target /다른디스크/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **통합 수명 주기 어휘**: `LIVE`(`engine:live`, `status:LIVE`), `DELETED`, `PREV_VERSION`을 함께 표시한다. 온전한 파일은 `files/`, 부분·미검증 파일은 `files_partial/`로 저장되며 파일별 상태·손상 범위·SHA-256이 `manifest.json`에 기록된다.
- **파일시스템별 정직한 근거**:
  - **Ext2/3/4**: JBD2 저널을 메모리에서 재구성해 블록·크기·할당이 일치할 때만 `VERIFIED`. 빈 공간 탐색 기본 상한은 추정 파일 4,096개·1 GiB(`--max-inferred-files`·`--max-inferred-bytes`로 확장).
  - **XFS (v4 / v5 CRC32C)**: 할당 그룹 B+tree(`IABT`/`FIBT`), v2/v3 inode, local/extent/BMAP 포크, v2/v3 디렉터리, xattr, 순환 로그(`0xFEEDBABA`)를 읽기 전용으로 해석한다. 복구는 거부한다(`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (단일 장치)**: 슈퍼블록 사본(64 KiB / 64 MiB / 256 GiB), CoW B-tree, 청크·스트라이프 매핑, 스냅샷·서브볼륨, 고아 리프, 인라인/zlib/LZO/zstd extent를 읽는다. 누락 장치·RAID5/6/10·미검증 체크섬은 정직하게 경고하며 복구는 거부한다(`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS**: 이중 체크포인트(`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT 비트맵, 노드/인라인/직접/간접 배치, 고아 스캔과 `fscrypt` 경고(`F2FS_ENCRYPTED`)를 제공한다. 복구는 거부한다(`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS**: 단일 vdev·단일 멤버 미러 vdev 레이블(L0~L3), XDR `nvlist`, uberblock 링, 스냅샷·체크포인트, MicroZAP/FatZAP, SA/레거시 znode MACB 시각, Fletcher-4/SHA-256 검증, LZ4/gzip/zstd를 지원한다. 복구는 거부한다(`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660(Joliet/Rock Ridge)·UDF 2.60·SquashFS v4.0**: 읽기 전용 광학·압축 파일시스템(생존 파일 전용; SquashFS gzip/LZ4/zstd). 복구는 거부한다(`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32·exFAT**: 저널·삭제 시각이 없으므로 절대 `VERIFIED`가 아니다(`RECORDED_RUN` / `HEURISTIC`, 재사용 시 `reused_by`). FAT1/FAT2 및 exFAT 예비 부트 영역을 자동 대조한다.
  - **HFS+ / HFSX**: 할당 비트맵, 목록·조각 B-tree, UTF-16BE 이름(Linux·Windows NFD→NFC), 리소스 포크, 하드 링크, 원형 저널 전체 검사(온전·미할당이면 `VERIFIED`).
  - **APFS(비암호화)**: Fletcher-64 검증 `NXSB`/`APSB`, 복제(`CLONED_EXTENT`), `decmpfs`(zlib·LZVN·LZFSE), 3단계 근거(`SNAPSHOT`/`engine:snapshot`, `CHECKPOINT`/`engine:checkpoint`, `MAPPED_ORPHAN`/`engine:orphan`). 암호화된 볼륨은 `ENCRYPTED_APFS`.
  - **NTFS**: `$MFT`(조각난 `$MFT`·`$MFTMirr`), USA 픽스업, `$ATTRIBUTE_LIST`, UTF-16LE 이름, sparse, 순수 Rust LZNT1, 이름 있는 ADS(`file:stream`), `$UsnJrnl:$J`(V2/V3) 삭제 시각, `$LogFile` 머리글. 단계: `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS는 추측 없이 정직하게 보고.

## 모드 2 — 프로 포렌식·무결성 검사

### 복구 전 S.M.A.R.T. 상태 점검·하드웨어 식별 (`necrofs smart`)

`smartctl` 없이 NVMe/ATA 디스크 상태를 직접 읽는다(철저히 읽기 전용, 0바이트 기록, `--agent` 허용):

```sh
necrofs devices --smart                                  # 물리 디스크 목록에 S.M.A.R.T. 요약 첨부
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log 0x02 / ATA(SAT-4)
necrofs smart --source disk.img --json                   # 정직하게 NOT_A_PHYSICAL_DISK 보고
```

고장 징후 디스크는 `CRITICAL_IMAGING_RECOMMENDED`로 표시하고 스캔 전 즉시 이미징을 권고한다.

### 내장 교차 OS 무결성 검사기 (`necrofs check`)

GPT/MBR 파티션 테이블과 12개 파일시스템 계열을 기본 읽기 전용(가상·포렌식 컨테이너 포함)으로 검사한다:

```sh
necrofs check --source disk.E01 --json                                 # 읽기 전용(0바이트 기록)
necrofs check --source disk.img --partition 1 --repair --dry-run       # 안전 복구 미리 보기
necrofs check --source disk.img --repair --out-image repaired.img      # 원본 O_RDONLY 유지
```

선택적 `--repair`는 안전한 복구(예비 슈퍼블록·부트·GPT 복원, FAT1→FAT2 동기화, 체크섬·FSInfo 재계산, 정상 고아 비트맵 회수)만 수행한다. 교차 연결 블록, 더러운 저널·NTFS `$LogFile`, 손상된 B-tree, APFS(`APFS_REPAIR_UNSUPPORTED`)는 정직하게 거부하며 읽기 전용 `dump` 후 OS 기본 `fsck`/`chkdsk`/`diskutil` 사용을 안내한다.

### 다중 해시, MACB 필터, 이상 징후 탐지, 검색, bodyfile

모든 `scan`, `filter`, `dump`가 추가 읽기 없이 한 번의 순회로 **SHA-256·SHA-1·MD5**, **섀넌 엔트로피**, 매직 바이트 **MIME 형식**을 계산한다:

```sh
# 해시셋 IOC 대조 및 정상 화이트리스트 제외
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# 스트리밍 내용 검색(대소문자 무시 선택)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# MACB·atime 필터 및 이상 징후(TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Sleuth Kit 11필드 mactime bodyfile 및 MACB CSV 타임라인
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### 포렌식 수집·이미지 복제 (`necrofs image`)

```sh
# 배드 섹터 지도·체크포인트 이어받기 포함 raw 백업
necrofs image create --source /dev/sdb --out /다른디스크/backup.img --map /다른디스크/backup.map.json --resume

# 실시간 스트리밍 zstd/gzip 압축 + 분할(raw_sha256·compressed_sha256 동시 기록)
necrofs image create --source /dev/sdb --out /다른디스크/backup.img.zst --compress zst --split 4GiB

# Norton Ghost 방식 스마트 이미징(정상 지원 파일시스템의 미할당 빈 공간 건너뜀)
necrofs image create --source /dev/sdb --out /다른디스크/used.img --used-only

# E01(EWF v1) 다중 분할 포렌식 이미지와 사건 메타데이터
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /다른디스크/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "USB drive"

# AFF4 v1.0 ZIP64 포렌식 이미지(stored, deflate, snappy, lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /다른디스크/case01.aff4

# raw·컨테이너 이미지를 마운트되지 않은 비시스템 대상으로 복원(기본 재읽기 SHA-256 검증)
necrofs image write --source /다른디스크/case01.E01 --target /dev/sdc --dry-run

# 스마트 직접 디스크·파티션 복제(자동 확장, 안전한 스테이징 자동 축소, GPT GUID 재생성)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# raw·압축 디스크 이미지를 표준 출력으로 바로 스트리밍(로컬 임시 공간 불필요, --meta로 JSON 저장)
necrofs image create --source /dev/sdb --out - --compress zst --meta /다른디스크/backup.json > backup.img.zst
```

### 두 이미지 비교, OS 아티팩트, 카빙, YARA-lite, 보고서, 암호화 해제·HTTP 서버

아래 작업은 모두 철저히 읽기 전용(0바이트 기록, `--agent` 허용)이다:

```sh
# 12개 파일시스템 계열 두 이미지 비교(랜섬웨어 의심 항목·선택 --blocks)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# OS 아티팩트 추출(SQLite 삭제 행, .lnk, .pf, .evtx, 레지스트리 하이브, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# 범용 비할당 영역 파일 카빙(14개 이상 포맷, 정상 비트맵이 있으면 할당 영역 건너뜀)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /다른디스크/carved

# 외부 크레이트 없는 YARA-lite 규칙 매칭(12개 파일시스템 계열 전체)
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# 단일 오프라인 HTML/Markdown 포렌식 보고서(인라인 CSS 전용, 외부 CDN/JS/폰트 없음)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# 사용자가 직접 제공한 키로 암호화·복합 볼륨 읽기(LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# 디스크·이미지·컨테이너를 읽기 전용 HTTP/1.1 바이트 범위로 제공(변경 요청은 405 거부)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# 인증 헤더와 함께 원격 HTTP/HTTPS 바이트 범위 이미지 직접 검사·추출
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 시각적 섹터 맵·메타데이터 편집기·TUI 구조 워크플로·실제 도구 상호운용 확장

- **시각적 2D 섹터 맵 및 Hex+ASCII 검사기 (`necrofs map`, TUI `M`)**: Norton Disk Doctor 스타일의 읽기 전용 섹터 분포 지도(`Bad > Metadata > Journal > Deleted > Used > Free`), 줌·구조 맵파일 오버레이, 헤더 주석이 포함된 16바이트 Hex+ASCII 덤프(`--agent` 허용).
- **마운트 없는 볼륨·파티션 메타데이터 편집기 (`necrofs meta show|set`, TUI `E`)**: Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5, GPT/MBR의 라벨·UUID/시리얼·GPT/MBR 식별자·dirty 플래그를 체크섬·백업을 유지하며 편집합니다. 기본 드라이런, `--shadow-overlay`/`--out-image`, 직접 쓰기 시 인간 승인 플래그와 `NFOVL001` 백업을 강제합니다(`kernel_notified: false`).
- **TUI 복구·탐색 워크플로(8개 언어)**: `g`(디스크 이미지 내보내기 / 복제) 다중 패스 배드 섹터 구조 마법사, `F5` 선택 파일을 새 GPT `.img`(FAT32/exFAT/Ext4/NTFS)로 바로 내보내기, `O` 빠른 지정 파일 찾기(CLI `scan --stop-after <COUNT>`), `B` 읽기 전용 부팅 진단, 작은 터미널에 맞춘 스크롤 메뉴.
- **실제 OS 도구 상호운용 확장**: ISO 9660(`xorriso` Joliet·Rock Ridge, 더미 LBA 공유 빈 파일 수정), SquashFS v4, UDF, macOS APFS(`hdiutil` UDRW/UDZO, 스냅샷 오프셋 `0xD8`·`OMAP_VAL_DELETED`·`xp_desc_blocks` 수정), OpenZFS(조건부 건너뛰기) 테스트 추가.

### v1.1.0 심층 복구·배드 섹터 구조·부팅 복구·섀도우 오버레이

- **Copy-on-Write 섀도우 복구 오버레이 (`NFOVL001`)**: `check --repair`, `part` 변경 하위 명령, `fs put|mkdir|rm`, `boot repair`에서 `--shadow-overlay <PATH>`로 원본을 `O_RDONLY`로 유지한 채 수정분을 오버레이에 기록하고, `boot check`를 포함한 모든 읽기 명령에서 `--overlay <PATH>`로 미리 봅니다. `necrofs overlay inspect|apply|rollback`은 기본 드라이런과 `.nfovlbak` 롤백 백업, 원본 지문 검증(`OVERLAY_SOURCE_MISMATCH`)을 제공합니다.
- **배드 섹터 다단계 구조 이미징 (`necrofs image rescue`)**: `ddrescue` 호환 맵파일(`--resume`, 완료·불량 구간 재읽기 0회), 메타데이터·생존 파일 우선 읽기, 4단계 복사(고속·스크랩·분할·재시도)를 지원합니다.
- **마운트 없는 부팅 진단·안전 오프라인 복구 (`necrofs boot check|repair`)**: UEFI ESP PE 바이너리, Windows BCD `regf` GUID/MBR, Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID, MBR 활성/보호 플래그를 점검·복구합니다(기본 드라이런, `.nfpart` 백업, `--out-image`/`--shadow-overlay`, `kernel_notified: false`).
- **백업 헤더 자동 폴백·롤백·단편화 카빙**: FAT32/exFAT/NTFS 백업 VBR, HFS+/HFSX 보조 볼륨 헤더, XFS AG1 백업 슈퍼블록, Btrfs `super_roots[4]` 롤백, F2FS 이중 체크포인트 폴백, `necrofs carve --fragmented`(PNG, SQLite, JPEG)를 지원합니다.
- **NTFS 대형 디렉터리 B-트리 쓰기**: `$INDEX_ALLOCATION` 승격, 높이 2 이상 분할, `fs rm` 재균형/축소(실제 `mkntfs` 85개 파일 스트레스 검증).
- **실시간 스트리밍 스캔·속도 스파크라인·WAL 카탈로그**: TUI는 스캔 중 탐색·미리보기·복구(복구 시 자동 일시정지)를 지원하며 하단 진행 바에 `▁▂▃▄▅▆▇█` 속도 그래프, MiB/s, 블록 위치·크기, 경과/ETA, `z` 일시정지/`Z` 중지를 8개 언어로 표시합니다. CLI `scan --stream`은 SQLite WAL 증분 커밋 기반 NDJSON 이벤트를 출력합니다.

## Rust 라이브러리 크레이트로 사용하기

기본 기능(`cli`, `tui`, `update`)을 끄면 `clap`, `crossterm`, `unicode-width`, `ureq` 없이 가벼운 핵심 엔진만 임베딩할 수 있다:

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
// 오프라인 S.M.A.R.T. 해석: decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

피처 플래그: `cli`(`dep:clap`), `tui`(`cli`, `dep:crossterm`, `dep:unicode-width`), `update`(`dep:ureq`); `default = ["cli", "tui", "update"]`. 공개 파사드 모듈: `disk`, `scan`(`catalog`, `filters`), `extract`(`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, 그리고 `BlockReader`, `Error`, `Result`.

## C·Python에서 사용하기 (`ffi/`, `python/`)

워크스페이스 멤버 `ffi/`(`necrofs-ffi`)는 읽기 전용 라이브러리를 작은 C ABI로 감싼다. 모든 함수는 원본 경로와 선택적 JSON 옵션 객체를 받아 JSON 문서를 돌려준다. `cargo build --release -p necrofs-ffi`를 실행하면 `target/release/`에 공유 라이브러리 `libnecrofs_ffi.so`·`.dylib`·`necrofs_ffi.dll`과 정적 라이브러리 `libnecrofs_ffi.a`·`necrofs_ffi.lib`가 생긴다. 손으로 쓴 헤더 [`ffi/include/necrofs.h`](ffi/include/necrofs.h)에 메모리 소유 규칙이 적혀 있다: 결과는 `necrofs_string_free`로 해제하고, `necrofs_last_error()`는 호출한 스레드의 마지막 실패를 `{"code", "message"}`로 알려 주며, Rust 패닉은 경계를 넘지 않는다. 읽기 전용 작업만 내보낸다(`probe`, `scan`, 다른 저장소로의 `extract`, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

Python 패키지 [`python/necrofs`](python/README.md)는 `ctypes`로 공유 라이브러리(`$NECROFS_LIB` 또는 패키지 폴더)를 불러 일반 딕셔너리를 돌려주고, 실패하면 `necrofs.NecrofsError`를 던진다:

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # 쓴 파일을 다시 읽어 SHA-256 확인
```

`cargo test -p necrofs-ffi`(또는 `cargo test --workspace`)는 Rust C-ABI 시험, 시스템 `cc`로 정적 라이브러리에 링크한 C 시험 프로그램, 그리고 합성 FAT32·Ext4 이미지에서 pytest 또는 unittest로 `python/tests`를 실행한다.

## 모드 3 — 파티션 도구 (`necrofs part`·TUI `p`)

raw 디스크나 raw `.img` 파일의 GPT/MBR 파티션 테이블을 관리하고 오프라인 파티션+파일시스템 크기 변경을 수행한다(CLI `necrofs part ...` 및 TUI 대상 화면 **`p`**, 크기 변경 **`s`**).

```sh
# 읽기 전용 조회, 파일시스템 서명 복구, 드라이런 미리 보기(0바이트 기록)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# 오프라인 파티션+파일시스템 크기 변경(안전 순서, --out-image로 원본 O_RDONLY 유지)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# 순수 Rust 파티션 포맷(FAT16/32, exFAT, Ext4, NTFS; 기본 드라이런)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# SHA-256 검증 .nfpart 백업 및 바이트 단위 원복
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- 하위 명령: `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **안전한 순서와 디스크 전용 기록**: 축소는 뒤쪽 데이터를 옮기고 파일시스템을 동기화한 **뒤** 파티션 끝을 줄이고, 확장은 경계를 늘리고 동기화한 **뒤** 파일시스템을 확장한다. 디스크·이미지 섹터에만 기록하며(`sync_all()`, `kernel_notified: false`; `BLKPG`, `BLKRRPART`, `IOCTL_DISK_UPDATE_PROPERTIES` 미호출) OS가 새 배치를 보게 하려면 재연결하거나 `partprobe` 등을 실행한다.
- 쓰기 전 자동 `.nfpart` 백업을 남긴다(`--no-backup` 제외). 컨테이너(`READONLY_CONTAINER`), 더러운 파일시스템(`DIRTY_FILESYSTEM`), 공간 부족(`INSUFFICIENT_SPACE`), 겹침(`OVERLAPPING_PARTITION`), 암호화 볼륨(`ENCRYPTED_FILESYSTEM`), APFS(`APFS_RESIZE_UNSUPPORTED`)를 거부한다.

## 모드 4 — 명시적 쓰기 확인 명령

모든 일반 조회·복구 명령은 끝까지 `O_RDONLY`다. 디스크 바이트를 바꿀 수 있는 명령은 모두 명시적 안전 관문을 거친다:

```sh
# 마운트 없는 파일 복사·폴더 생성·삭제(FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# 특정 파일 데이터·메타데이터·저널 기록만 선택 제로필
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### 통합 안전 관문표

| 명령 | 기본 동작 | 사본 모드(`--source` `O_RDONLY`) | 원본 직접 쓰기 확인 | `--agent` 원본 쓰기 | 마운트·시스템 디스크 | 컨테이너 |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | 읽기 전용(0 B) | — | — | 허용(읽기 전용) | 읽기 전용 질의 | `NOT_A_PHYSICAL_DISK` 보고 |
| `diff` / `artifacts` / `carve` / `report` | 읽기 전용(0 B) | — | — | 허용(읽기 전용) | RO 마운트 안전 | 허용(읽기 전용, 원격 HTTP 포함) |
| `serve` | 읽기 전용 HTTP/1.1(쓰기 `405`) | — | — | 허용(읽기 전용) | RO 마운트 안전 | 읽기 전용 제공; 비루프백은 인증 또는 `--allow-unauthenticated` 필수 |
| `check`(`--repair` 없음) | 읽기 전용(0 B) | — | — | 허용(읽기 전용) | RO 마운트 경고 | 허용(읽기 전용, 원격 HTTP 포함) |
| `check --repair` | `--dry-run`(0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <정확한_원본>` | 거부(종료 22, `HUMAN_REQUIRED`) | 거부(종료 22) | 거부(`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run`(0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <정확한_원본>` | 거부(종료 22, `HUMAN_REQUIRED`) | 거부(종료 22) | 거부(`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part`(변경)·`resize` | `--dry-run`(0 B) | `--out-image NEW_FILE`(`resize`) | `--allow-write` + `--i-understand-this-erases <정확한_원본>` | 거부(종료 22, `HUMAN_REQUIRED`) | 거부(종료 22) | 거부(`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run`(0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | 거부(종료 22, `HUMAN_REQUIRED`) | 거부(종료 22) | 거부(raw 전용, 원격 종료 22) |
| `image write` | `--dry-run`(0 B) | — | `--allow-write` + `--i-understand-this-erases` | 거부(종료 22, `HUMAN_REQUIRED`) | 대상 거부(종료 22) | 원본으로 실시간 해제 |
| `clone` | `--dry-run`(0 B) | — | `--allow-write` + `--i-understand-this-erases <정확한_대상>` | 거부(종료 22, `HUMAN_REQUIRED`) | 대상 거부(종료 22) | 원본 해제 지원, 대상 거부(`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## 정직한 한계

- 제자리에서 덮어쓴 자료나 SSD TRIM으로 지워진 자료는 되살릴 수 없다. SSD·NVMe·USB 플래시에서 논리 블록을 0으로 채우는 `wipe`는 FTL 웨어 레벨링 때문에 물리 셀 완전 소거를 보장하지 않는다(`SSD_WEAR_LEVELING_CAVEAT`).
- 사용자가 암호문구·원시 마스터 키·48자리 BitLocker 복구 암호를 제공하지 않으면 암호화 볼륨을 풀 수 없다(`UNLOCK_FAILED`, 종료 20). 구형 BitLocker AES-CBC/Elephant, 복구 보호기 없는 TPM 전용 볼륨, EFS, FileVault, 애플 실리콘 하드웨어 암호화 APFS는 지원하지 않는다.
- LVM2 thin pool, RAID6/10, 암호화·다중 vdev ZFS RAID-Z 풀(`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`), 그리고 지원 12개 파일시스템 계열(Ext2/3/4·XFS·Btrfs·F2FS·OpenZFS·ISO 9660·UDF 2.60·SquashFS v4.0·FAT12/16/32·exFAT·NTFS·HFS+/HFSX·비암호화 APFS) 이외는 읽지 못한다. 원격 HTTP/HTTPS 원본은 철저히 읽기 전용(`REMOTE_SOURCE_READONLY`, 종료 22)이며 원격 URL 위 볼륨 관리자 잠금 해제는 아직 적용하지 않는다.
- EWF v2(`.Ex01`, `EWF_V2_UNSUPPORTED`), 암호화 AFF4(`AFF4_ENCRYPTED`), 차분·backing file·암호화 VM 컨테이너, zstd QCOW2는 읽지 못한다.
- APFS의 제자리 복구·크기 변경·마운트 없는 쓰기·선택 제로필은 지원하지 않는다. XFS·Btrfs·F2FS·OpenZFS·ISO 9660·UDF·SquashFS v4는 읽기 전용만 지원하며(`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`), 마운트 없는 `fs` 쓰기는 FAT16/32·exFAT·Ext2/3/4·NTFS·HFS+/HFSX를 지원한다(APFS·FAT12는 `FS_WRITE_UNSUPPORTED`, BitLocker는 `BITLOCKER_ENCRYPTED`).
- 단일 장치 Btrfs는 RAID5/6/10 및 누락 장치를 재구성하지 못하며(`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`), F2FS는 `fscrypt` 암호화 파일을 복호화하지 못하고(`F2FS_ENCRYPTED`), 패스스루를 막는 USB 브리지는 `SMART_UNSUPPORTED_BY_BRIDGE`를 보고한다.
- 공개되지 않은 NTFS `$LogFile` redo/undo 전체 재실행은 시도하지 않으며, FAT/exFAT은 절대 `VERIFIED`가 아니고 삭제 시각이 없다.
- 새 Ext 이미지·블록 장치 내보내기(`dump --target-kind image|block`)는 Linux `mke2fs`/`debugfs`가 필요하다(폴더·`--archive` 내보내기는 모든 OS에서 동작).
- **시험 범위**:
  - **실제 OS 도구 상호운용 검증 완료**(`tests/os_interop.rs`, Ubuntu·macOS CI `interop` 작업, 마운트·`/dev`·`sudo` 없음): Ext2/3/4(`e2fsprogs`), FAT16/32(`dosfstools`), exFAT(`exfatprogs`), NTFS(`ntfs-3g`), XFS(`xfsprogs`), Btrfs(`btrfs-progs`), F2FS(`f2fs-tools`), VHD/VHDX/QCOW2/VMDK(`qemu-utils`), macOS HFS+·`UDRW`/`UDZO`/`ULFO` DMG(`hdiutil`), 그리고 `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix`로 검증한 `part format`.
  - **명세 기반 합성 이미지 전용(실제 OS 도구 미검증)**: OpenZFS·ISO 9660·UDF 2.60·SquashFS v4.0(`zpool`·`genisoimage`·`mkudffs`·`mksquashfs` 생성물 미시험), S.M.A.R.T. 실장치 질의, 암호화·복합 볼륨(`lvm2`/`mdadm`/`cryptsetup`/BitLocker), 물리 USB/NVMe/SATA 장치, Windows `chkdsk`. 가능하면 원본의 이미지 사본에서 작업한다.

## 문서 지도

| 문서 | 내용 |
|---|---|
| [SPEC.ko.md](docs/SPEC.ko.md) · [English](docs/SPEC.md) | 전체 기능·스키마·컨테이너·안전 명세 |
| [ONDISK.ko.md](docs/ONDISK.ko.md) · [English](docs/ONDISK.md) | 디스크 구조 근거표(Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, VM·E01/AFF4 컨테이너, GPT/MBR/`.nfpart`) |
| [DECISIONS.ko.md](docs/DECISIONS.ko.md) · [English](docs/DECISIONS.md) | 순차 설계 결정 기록(`D1`~`D165`) |
| [TESTING.ko.md](docs/TESTING.ko.md) · [English](docs/TESTING.md) | 시험 전략·고정 이미지·검증 모음 |
| [PLATFORMS.ko.md](docs/PLATFORMS.ko.md) · [English](docs/PLATFORMS.md) | Linux·macOS·Windows 내부 구조와 장치 확인표 |
| [PROGRESS.ko.md](docs/PROGRESS.ko.md) · [English](docs/PROGRESS.md) | 단계별 검증 근거와 시험 로그 |
| [CHANGELOG.md](CHANGELOG.md) | 릴리스 이력(`0.2.0`~`1.2.0`) |
| [docs/agent/](docs/agent/workflow.ko.md) · [English](docs/agent/workflow.md) | 내장 설명서(`necrofs agent-guide`): 작업 절차·안전·종료 코드·필터·엔진·출력·한계·문제 해결 |
| [docs/design/necrofs-v0.2-review.ko.md](docs/design/necrofs-v0.2-review.ko.md) · [English](docs/design/necrofs-v0.2-review.md) | 초기 v0.2 설계 검토 원문(이력 보존) |
| [AGENTS.ko.md](AGENTS.ko.md) · [English](AGENTS.md) | 저장소 기여 안내 |

SQLite가 함께 빌드되므로(`rusqlite` bundled) Rust와 C 컴파일러만으로 빌드된다. 어느 OS에서나 `cargo test --test portable`로 이식 흐름을 시험할 수 있으며, Linux 전체 시험(`cargo test`)은 Python 3.11+, zstd, e2fsprogs를 추가로 사용한다.
