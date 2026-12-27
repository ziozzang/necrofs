# necrofs

Ext3·Ext4 디스크, USB 메모리와 메모리 카드에 흔한 exFAT·FAT32·FAT16, macOS의 HFS+·HFSX·비암호화 APFS 볼륨, 그리고 Windows NTFS 볼륨에서 지워진 파일을 이름과 함께 되살린다. 물리 디스크, 원시 `.img`, 가상 디스크 컨테이너(`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`)를 읽기 전용으로 직접 읽는다. 아무것도 마운트하지 않고 운영체제가 그 파일시스템을 몰라도 되므로 Linux, macOS, Windows에서 쓸 수 있다. [English](README.md)

![왼쪽은 지워진 파일, 오른쪽은 복구할 폴더](docs/images/files.ko.png)

**먼저 그 디스크를 그만 쓴다.** 무엇이든 새로 쓰면 지워진 파일이 영영 사라질 수 있다. 마운트를 풀고, 되살린 파일은 다른 디스크에 저장한다.

## 랜섬웨어 감염이나 불의의 디스크 사고로 파일을 잃었나요?

전원을 끄고 감염·손상된 디스크를 부팅하거나 마운트하지 않은 채, 다른 컴퓨터에서 읽기 전용으로 바로 확인해 볼 수 있다.

- **흔적이 덮이기 전에 지워진 원본 회수**: 많은 랜섬웨어는 암호화한 새 파일을 만들고 원본을 삭제하거나, 사고 직전의 스냅샷·저널 기록을 남긴다. necrofs는 마운트 없이 디스크와 이미지를 철저히 읽기 전용으로 읽으므로, 부팅이나 마운트로 저널이 덮이기 전에 **Ext3/Ext4 JBD2 저널**, **APFS 스냅샷·체크포인트**, **HFS+ 원형 저널**, **NTFS `$MFT` / `$UsnJrnl`**, **FAT/exFAT 디렉터리 항목**에서 지워진 원본을 꺼낼 수 있다.
- **마운트 없는 교차 OS 긴급 복사**: 부팅되지 않는 디스크, 다른 운영체제에서 쓰던 USB 메모리, 가상 머신·디스크 컨테이너 이미지(`.img`, `.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`) 안의 Linux Ext, macOS HFS+/APFS(Linux·Windows에서 한글 NFD→NFC 자동 조합 포함), Windows NTFS, FAT/exFAT 파일을 운영체제에 상관없이 직접 읽고 꺼낸다.
- **정적 실행 파일 하나로 사고 대응 전 과정 처리**: 상태가 나쁜 디스크를 불량 섹터 지도·이어받기와 함께 안전하게 복제하고(`necrofs image create`), 파일을 검사·추출하며(`necrofs scan`·`dump`·`tui`), 범위·SHA-256 검증을 거쳐 복원하거나(`necrofs image write`), 필요한 경우 특정 민감 파일과 저널 흔적만 골라 0으로 지울 수 있다(`necrofs wipe`, 쓰기 확인 가드 적용).
- **정직한 한계**: 제자리(in-place) 바이트 덮어쓰기, SSD TRIM·플래시 웨어 레벨링으로 사라진 데이터, 잠긴 BitLocker 및 암호화된 APFS 볼륨은 되돌릴 수 없다.

## 설치

[릴리스 페이지](https://github.com/ziozzang/necrofs/releases)에서 자기 운영체제의 묶음을 받아 `SHA256SUMS`와 비교하고 푼다. 실행 파일 하나이며 다른 것은 필요 없다.

| 운영체제 | 묶음 |
|---|---|
| Linux, 인텔·AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, 애플 실리콘 | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, 인텔 | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, 인텔·AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

실행 파일에 서명은 없다. macOS가 열기를 거부하면 푼 폴더에서 `xattr -d com.apple.quarantine necrofs`를 실행한다. Windows에 SmartScreen 경고가 나오면 「추가 정보」, 「실행」을 차례로 고른다.

직접 빌드하려면 Rust(시험에 쓰는 판은 1.100)와 C 컴파일러가 필요하다: `cargo build --release`.

설치된 실행 파일은 GitHub 릴리스에서 바로 갱신할 수 있다(`SHA256SUMS` 대조 뒤 교체):

```sh
necrofs update --check   # 새 판이 나왔는지 확인만 한다
necrofs update           # 내려받아 SHA-256을 확인한 뒤 실행 파일을 바꾼다
```

대화형 터미널에서 일반 명령을 실행하면 하루 한 번 백그라운드에서 새 판 여부를 확인해 한 줄로 알린다(오프라인, 파이프, `--agent` 모드, 화면(TUI), 또는 `NECROFS_NO_UPDATE_CHECK=1` 설정 시에는 아무것도 하지 않는다).

## 빠른 시작

디스크를 읽으려면 관리자 권한이 필요하다. Linux와 macOS에서는 `sudo`를 쓰고, Windows에서는 터미널을 「관리자 권한으로 실행」한다. 이미지 파일에는 필요 없다.

```sh
sudo ./necrofs                       # 화면: 디스크 고르기, 검사, 파일 표시, 복구
./necrofs tui --source disk.img      # 이미지로 같은 일을 한다
```

명령으로 하려면:

```sh
necrofs devices                                   # 어떤 디스크가 있나
necrofs devices --source /dev/sdb                 # 그 디스크에 무엇이 있나
necrofs scan --only '*.docx' --source /dev/sdb --partition 2   # 빠름: 전체 해시 없이 생존·삭제 파일 찾기
necrofs dump --only /work/report.pdf --source /dev/sdb --partition 2 --target /other-disk/selected
necrofs scan --quick --source /dev/sdb --partition 2     # 몇 초: 생존 파일 + 저널이 기억하는 것
necrofs scan --source /dev/sdb --partition 2 --catalog /other-disk/case.sqlite    # 전부
necrofs dump --source /dev/sdb --partition 2 --catalog /other-disk/case.sqlite --target /other-disk/recovered
```

디스크 이름은 Linux에서 `/dev/sdb`나 `/dev/nvme0n1`, macOS에서 `/dev/disk4`, Windows에서 `\\.\PhysicalDrive1`이다. 검사가 끊기거나 디스크가 빠졌으면 같은 검사를 다시 실행한다. 멈춘 곳에서 이어 간다.

검증된 파일은 `files/`에, 손상됐거나 확실하지 않은 파일은 `files_partial/`에 들어가고 `manifest.json`이 하나하나를 설명한다. 블록, 크기, 할당 상태가 증거와 모두 맞을 때만 검증됐다고 한다. 그래도 중요한 파일은 직접 열어 본다.

## 할 수 없는 것

- 덮어쓴 자료, 그리고 SSD가 삭제 뒤 곧 하는 TRIM으로 지워진 자료를 되살리는 것.
- 모든 파일의 이름을 찾는 것. 빈 공간에서만 찾은 것은 이름이 없거나, 추정한 이름이라고 표시된다.
- LVM 볼륨, 소프트웨어 RAID 구성원, 암호화 볼륨을 읽는 것. 알아보고 그렇다고 알린다.
- Ext2, Ext3, Ext4, exFAT, FAT32, FAT16, FAT12, HFS+, HFSX, 비암호화 APFS, NTFS가 아닌 파일시스템을 읽는 것.
- 암호화된 APFS 볼륨(FileVault나 하드웨어 묶음 암호화)을 읽는 것. 비밀번호 해제는 아직 없으며, 애플 실리콘 맥 내장 SSD는 하드웨어로 묶여 있어 떼어 낸 디스크로는 풀 수 없다.
- exFAT·FAT에서 꺼낸 파일이 온전하다고 장담하는 것. 이 형식들은 삭제 기록을 남기지 않아서 이런 파일은 기껏해야 「확인 안 됨」이다. 이름, 크기, 첫 클러스터는 남지만, 큰 파일의 나머지 자리는 짐작하는 경우가 많다. 자리를 다른 파일이 다시 쓴 파일은 손상으로 표시하고 지금 그 자리를 쓰는 파일 이름을 알려 준다. [FAT와 exFAT](#fat와-exfat) 참고.
- Linux가 아닌 곳에서 새 Ext 이미지나 블록 장치로 내보내는 것.

새 소프트웨어다. 할 수 있으면 디스크의 이미지를 만들어 작업한다. 진짜 기계에서 무엇을 해 봤고 무엇을 안 해 봤는지는 [docs/PLATFORMS.ko.md](docs/PLATFORMS.ko.md)에 있다. 실제 USB 디스크로는 아직 해 보지 않았다.

## FAT와 exFAT

USB 메모리, SD 카드, 카메라는 대개 exFAT나 FAT32를 쓴다. necrofs는 부트 섹터를 보고 이를 찾는다. 메모리 전체로 포맷됐든, 파티션 안에 있든, 첫 섹터가 망가져 예비 사본만 남았든 같다. 같은 명령과 같은 화면으로 읽는다.

- 지운 파일은 삭제 뒤에도 남는 디렉터리 항목에서 긴 이름과 함께 찾는다. 지운 폴더도 첫 클러스터가 아직 폴더 모양이면 들어가 본다.
- 저널이 없으므로 「확인됨」은 하나도 없다. 항목에 모든 클러스터가 적혀 있으면(클러스터 하나짜리 파일, 한 덩어리로 저장된 exFAT 파일) `confidence`가 `RECORDED_RUN`, 첫 클러스터 뒤를 이어진 것으로 가정했으면 `HEURISTIC`이다. 파일마다 `flags`와 `details`를 읽는다.
- 망가진 표는 사본끼리 견준다(FAT 두 벌, exFAT 예비 부트 영역). 무엇을 썼는지 보고서에 적는다. 클러스터 연결이 돌거나 범위를 벗어나면 멈추고 알린다.
- `journal`과 `timeline`은 보여 줄 것이 없다고 답한다. 삭제 시각은 기록되지 않는다.

```sh
necrofs devices --source /dev/sdc                                  # exfat이나 fat32와 --partition 번호가 보임
necrofs scan --source /dev/sdc --partition 1 --catalog /다른디스크/stick.sqlite
necrofs filter --source /dev/sdc --partition 1 --catalog /다른디스크/stick.sqlite --filter engine:directory
necrofs dump --source /dev/sdc --partition 1 --catalog /다른디스크/stick.sqlite --target /다른디스크/recovered
```

지금까지는 시험이 만든 그림 파일만 읽어 봤다. Windows, Mac, 카메라가 쓴 실제 메모리는 아직 읽어 보지 않았다.

## 맥 디스크 (HFS+, HFSX, APFS)

necrofs는 HFS+, HFSX(대소문자 구분), 비암호화 APFS 볼륨을 같은 명령과 두 칸 화면으로 읽기 전용 직접 읽는다:

- **HFS+와 HFSX**: 할당 비트맵, 목록(Catalog)·조각(Extents Overflow) B-tree(UTF-16BE 이름, 하드 링크, 리소스 포크), 예비 볼륨 헤더, 원형 저널 전체를 읽는다. 검사합이 맞는 저널 묶음에서 지워지기 전 목록이 남고 블록이 아직 비어 있으면 `EXACT_EXTENT`·`VERIFIED`가 된다. 다른 파일이 덮은 블록은 `PARTIAL`과 `reused_by`, 이미 돌아 덮인 저널은 `JOURNAL_WRAPPED`로 알린다.
- **APFS**: 컨테이너(`NXSB`)·볼륨(`APSB`)·객체 지도·B-tree 마디의 Fletcher-64 검사합을 확인한다. 근거 등급을 셋으로 정직하게 나눈다: 스냅샷(`SNAPSHOT`, `engine:snapshot`, 가장 높음), 기록 시점(`CHECKPOINT`, `engine:checkpoint`, 높음), 빈 자리에 남은 B-tree 마디(`MAPPED_ORPHAN`, `engine:orphan`, 중간, 절대 `VERIFIED` 아님). 복제(`CLONED_EXTENT`)와 투명 압축(`com.apple.decmpfs`: zlib 3/4, LZVN 7/8, LZFSE 11/12)을 푼다.
- **암호화된 APFS**: 짐작하지 않고 `ENCRYPTED_APFS`로 정직하게 알린 뒤 멈춘다. 비밀번호 해제는 이번에 넣지 않았다. 애플 실리콘 맥 내장 SSD처럼 하드웨어로 묶인 암호화는 떼어 낸 디스크로는 풀 수 없다.

```sh
necrofs devices --source mac-disk.img
necrofs inspect --source mac-disk.img --live-tree --json
necrofs scan --source mac-disk.img --catalog /다른디스크/mac.sqlite
necrofs filter --source mac-disk.img --catalog /다른디스크/mac.sqlite --filter engine:snapshot
necrofs dump --source mac-disk.img --catalog /다른디스크/mac.sqlite --target /다른디스크/recovered
```

지금까지는 시험에서 만든 그림 파일만 읽어 봤고, macOS가 실제로 만든 디스크는 아직 읽어 보지 않았다.

## Windows NTFS

necrofs는 NTFS 볼륨(주·예비 부트 섹터, MBR·GPT·원시 이미지)을 같은 명령과 두 칸 화면으로 읽기 전용 직접 읽는다:

- `$MFT`(조각난 `$MFT`와 `$MFTMirr` 대체 포함), USA 픽스업, `$Bitmap`, `$ATTRIBUTE_LIST`, UTF-16LE `$FILE_NAME`, 디렉터리 B+트리, sparse 구간, 순수 Rust LZNT1 압축 해제, 이름 있는 대체 데이터 스트림(`file:stream`), `$Extend\$UsnJrnl:$J`(V2/V3) 삭제 시각, `$LogFile` 머리글을 읽는다.
- 엔진 `mft`(`--filter engine:mft`)와 정직한 근거 단계를 쓴다: MFT 내부 데이터는 `MFT_RESIDENT`, 보강된 외부 구간은 `RECORDED_RUN`, 미보강 구간은 `HEURISTIC`, 재사용 클러스터는 `PARTIAL`과 `reused_by`, 비-sparse 전부 0 파일은 `TRIMMED_SUSPECT`. Microsoft가 공개하지 않은 `$LogFile` redo/undo 전체 재실행은 시도하지 않으며 Ext 방식 `VERIFIED`는 붙이지 않는다.
- BitLocker(`-FVE-FS-`)와 EFS 암호화 스트림은 짐작하지 않고 정직하게 알린다. 지금까지는 시험이 만든 그림 파일만 읽어 봤고 Windows나 `mkntfs`가 만든 볼륨은 아직 읽어 보지 않았다.

## 가상 디스크 컨테이너와 이미지 복제

necrofs는 파일 확장자가 아니라 매직 바이트로 **VHD**(고정/동적), **VHDX**(고정/동적, CRC-32C 검증), **QCOW / QCOW2**(v1/v2/v3, zlib deflate), **VMDK**(`KDMV` monolithicSparse·streamOptimized·안전한 단일 평면 서술 파일), **VDI**(고정/동적), **DMG**(Apple UDIF: raw·zero·zlib·LZFSE) 컨테이너를 읽기 전용으로 자동 판별한다. 기존 명령(`devices --source`, `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, `tui`)이 컨테이너 안의 파티션과 Ext·FAT/exFAT·HFS+/APFS·NTFS 볼륨을 그대로 읽는다. 차분·backing file·암호화·로그 재실행 필요·미지원 압축 컨테이너는 정직하게 거부한다.

```sh
necrofs image create --source /dev/sdb --out /다른디스크/backup.img
necrofs image create --source disk.qcow2 --partition 1 --out /다른디스크/part1.img --map /다른디스크/part1.map.json --resume
necrofs image write --source /다른디스크/backup.img --target /dev/sdc --dry-run
```

- `necrofs image create`는 `whole_disk`와 `partition`을 구분해 읽기 전용으로 raw `.img`를 뜨며, 불량 섹터 재시도·0 채움·병합 `bad_ranges` 지도, 원자적 체크포인트/이어받기, 스트리밍 SHA-256, `<OUT>.json` 부가 메타데이터를 남긴다.
- `necrofs image write`는 raw `.img`나 지원 컨테이너(실시간 해제)를 마운트되지 않고 시스템 디스크가 아닌 대상에 기록한다. `SCOPE_MISMATCH`와 크기 초과를 거부하며, 기본은 `--dry-run`, 실제 기록에는 `--allow-write`와 `--i-understand-this-erases` 둘 다 필수고 `--agent`에서는 무조건 거부한다(종료 22). 완료 뒤 재읽기 SHA-256 검증이 기본이다. 지금까지는 합성 이미지로만 시험했다.

## 화면으로 쓰기

터미널에서 `necrofs`를 실행한다. 디스크나 이미지를 바로 열려면 `necrofs tui --source disk.img`를 쓴다.

1. **대상 고르기.** 왼쪽에서 디스크나 이미지 파일을 열고 오른쪽에서 ext 구간을 고른다. 디스크는 마운트하지 않은 채로 둔다. 읽기 전용으로 직접 읽으며, 파티션 표가 사라진 디스크도 뒤져 찾는다.
2. **검사.** 빠른 검사는 저널만 읽는다. 전체 검사는 빈 공간까지 살피며, 복구하려면 필요하다.
3. **살펴보기.** F3은 파일을 글이나 16진수로 보여 준다. F6은 언제 무엇이 지워졌는지와 파일마다의 근거를 보여 준다. 스페이스로 표시한다.
4. **복구.** F5는 표시한 파일을 새 폴더에 쓴다. 다른 디스크에 둔다. 검증된 파일은 `files/`, 손상되거나 불확실한 파일은 `files_partial/`에 들어가고 `manifest.json`이 하나하나 설명한다.

F1에 모든 키가 나온다. F키마다 같은 일을 하는 글자 키가 있고, Esc를 누른 뒤 숫자를 눌러도 된다. 권한이 더 필요한 디스크면 실행할 명령을 그대로 보여 준다. 검사 중에 USB 디스크가 빠지면 다시 꽂으면 된다. 같은 디스크인지 확인한 뒤 이어 간다.

화면은 시스템 언어를 따른다. 한국어 시스템에서는 한국어, 그 밖에는 영어다. `--lang ko`나 `--lang en`으로 고를 수 있다. 보고서와 복구 결과는 언어에 따라 달라지지 않는다.

사진은 시험용 파일시스템 둘을 담은 디스크 이미지를 실제로 연 화면이다.

| 대상 고르기 | 시간 순서와 근거 |
|---|---|
| ![디스크와 그 안의 구간](docs/images/target.ko.png) | ![삭제 순서와 한 파일의 이력](docs/images/timeline.ko.png) |

## 명령으로 쓰기

스크립트와 에이전트는 같은 일을 명령으로 한다.

`necrofs devices`로 디스크 목록을 본다(USB만 보려면 `--usb`). `necrofs devices --source disk.img`로 디스크나 디스크 전체 이미지 안의 구간을 보고, 거기 나온 `--partition`이나 `--offset`을 `inspect`, `scan`, `dump`에 붙인다.

`necrofs scan --quick`은 저널만 읽어 몇 초 안에 답하고, `necrofs scan --full`(기본값)은 빈 공간 전체도 찾아 카탈로그를 만든다. 전체 검사가 끊기거나 디스크가 빠지면(종료 코드 23) 같은 디스크에 같은 명령을 다시 실행할 때 이어 간다. 고른 바이트와 겹치는 것이 쓰기 가능하게 마운트되어 있으면 원본을 거부하며, 이 규칙은 세 운영체제에서 같다. 읽기 전용으로 마운트된 파일시스템은 경고와 함께 읽는다. `necrofs doctor`는 복구를 시작할 수 있는지를 `ready`로 알려 준다. 빈 공간 탐색은 추정 파일 4096개, 합계 1 GiB에서 멈추며 `--max-inferred-files`, `--max-inferred-bytes`로 한도를 올릴 수 있고, 한도에 닿으면 LIMIT REACHED라고 알린다.

SQLite가 함께 빌드되므로 Rust와 C 컴파일러만 있으면 빌드된다. `cargo test --test portable`은 다른 것을 설치하지 않고도 어느 운영체제에서나 전체 흐름을 돌린다. Linux의 전체 시험 `cargo test`에는 Python 3.11 이상, zstd, e2fsprogs도 필요하다. 일반 시험은 커밋한 이미지의 압축을 풀어 일반 사용자 권한으로 읽는다. [단계별 결과](docs/PROGRESS.ko.md) · [명세](docs/SPEC.ko.md) · [시험](docs/TESTING.ko.md) · [설계 원문](docs/design/necrofs-v0.2-review.ko.md)

`necrofs inspect --source copy.img --json`으로 언마운트 이미지를 검사한다. 루프 장치 안전성 게이트는 `cargo build && scripts/test_loop_safety.sh`로 실행한다. [명령 안내](docs/agent/workflow.ko.md)

`necrofs inspect --source before.img --live-tree --json`으로 현재 파일의 경로·블록 목록·해시를 검사한다. 언마운트한 이미지에서 저널로 삭제 파일을 복구하려면 다음 명령을 사용한다. 복구용 매체에 카탈로그 경로와 비어 있는 출력 디렉터리 또는 새 디렉터리 경로를 지정한다.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

저널에서 파일을 찾지 못하면 고아 매핑과 미할당 블록의 흔적도 검사한다. 이름 단서와 Git 개별 객체도 살핀다. 추정 결과는 `files_partial/recovered/`에 저장하며 확신도가 낮다. [복구 엔진](docs/agent/engines.ko.md)

각 파일의 상태·손상 바이트 구간·SHA-256은 `manifest.json`에서 확인한다. 삭제 전에 독립적으로 기록한 해시가 있으면 복구한 내용이 원본과 일치하는지 대조할 수 있다.

## 새 이미지나 블록 장치로 복구하기

```sh
necrofs dump --source copy.img --target restored.img --target-kind image --dry-run
necrofs dump --source copy.img --target restored.img --target-kind image
```

자동 크기는 선택한 복구 파일 용량을 기준으로 계산한다. 원본보다 작은 장치에도 파일이 들어갈 수 있다. 기본 ext4에 파일과 메타데이터, 매니페스트를 저장한 뒤 모든 파일을 다시 읽어 검증한다. tar 입력을 지원하는 mke2fs와 debugfs가 필요하며 e2fsprogs 1.47.2에서 시험했다. 블록 장치는 마운트를 해제한 뒤 계획을 확인하고 덮어쓰기 옵션에 장치 경로를 그대로 적는다. [장치 사용 예와 작업 공간](docs/agent/workflow.ko.md)

## 자동 복구 절차

`necrofs agent-guide --ko`로 내장 안내를 읽는다. `necrofs --agent plan --source copy.img --target restored`는 파일을 만들지 않고 실행할 명령과 인자를 보여 준다. 에이전트는 표준 출력의 마지막 result와 복구 파일별 manifest 판정을 확인한다. `necrofs filter --source copy.img --filter status:partial`로 부분 복구 후보를 볼 수 있다.

## 선택 제로필 (`wipe`)

일반 명령은 모두 끝까지 원본 읽기 전용(`O_RDONLY`)이다. 다른 살아 있는 파일이나 삭제 파일은 건드리지 않고 특정 파일의 데이터 영역·메타데이터·저널 기록만 0으로 채워야 할 때는 전용 `necrofs wipe` 명령을 쓴다:

```sh
# 기본 드라이런: 덮어쓸 바이트 구간과 경고만 출력하고 0바이트도 쓰지 않음
necrofs wipe --source copy.img --match "secret.txt" --json

# 사본 정제 모드: 원본은 읽기 전용(O_RDONLY)으로만 읽고 새 이미지 작성
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img

# 원본 직접 소거(언마운트 필수, 두 옵션 모두 필수, --agent 모드에서는 무조건 거부)
necrofs wipe --source copy.img --match "secret.txt" --allow-write --i-understand-this-erases
```

- 지원 형식: Ext3/Ext4(JBD2 `csum_v2`/`csum_v3` 체크섬 재계산 포함), FAT12/16/32·exFAT, NTFS(USA 픽스업 재봉인 및 `$UsnJrnl:$J`/`$LogFile` 마스킹), HFS+/HFSX(원형 저널 체크섬 재계산 포함). `--clear-journal`을 주면 저널 영역 전체를 0으로 초기화한다.
- **APFS**는 CoW 스냅샷과 연쇄 Fletcher-64 체크섬 때문에 컨테이너를 깨뜨릴 수 있어 정직하게 거부한다(`APFS_COW_UNSUPPORTED`).
- **물리적 한계(`SSD_WEAR_LEVELING_CAVEAT`)**: SSD·NVMe·USB 플래시에서는 논리 블록을 0으로 덮어도 FTL 웨어 레벨링 때문에 기존 물리 셀에 잔존 데이터가 남을 수 있다.

## 파티션 테이블 편집기·오프라인 크기 변경 (`part`·TUI)

raw 디스크나 raw `.img` 파일의 GPT/MBR 파티션 테이블을 조회·초기화·추가·수정·확장·**오프라인 크기 변경(파티션+파일시스템 동시)**·삭제하고, 손상된 GPT 사본을 복구하거나 파일시스템 서명(Ext2/3/4, FAT12/16/32/exFAT, NTFS, HFS+/HFSX, APFS)으로 잃어버린 파티션을 되살리며 `.nfpart` 백업·복원을 수행할 수 있다. CLI(`necrofs part ...`)와 TUI 대상 화면의 **`p`** 키(`파일 -> 파티션 편집`, 크기 변경은 **`s`** 키)에서 모두 지원한다.

```sh
# 읽기 전용 조회와 드라이런 미리 보기(기본값, 0바이트 기록)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part recover --source copy.img --dry-run

# 실제 디스크 쓰기(두 옵션 모두 필수, 자동 .nfpart 백업, --agent에서는 거부)
necrofs part resize --source copy.img --partition 1 --size 32MiB --allow-write --i-understand-this-erases copy.img
```

- **오프라인 리사이저 엔진**: **FAT16/FAT32**, **exFAT**(앞쪽 빈 공간이 흩어지면 옮긴 `NoFatChain` 파일 변환), **Ext2/Ext3/Ext4**(데이터·디렉터리·extent 분할·뒤쪽 그룹 inode·하드링크·`metadata_csum` CRC32C), **NTFS**(실행 목록·ADS·`$Bitmap`·USA 픽스업·백업 부트 섹터), **HFS+/HFSX**(데이터·리소스 포크·백업 볼륨 헤더)의 확장과 뒤쪽 데이터 재배치 축소를 지원한다. **APFS**는 정직하게 거부한다(`APFS_RESIZE_UNSUPPORTED`, `diskutil apfs resizeContainer` 안내).
- **안전한 순서와 디스크 전용 기록**: 축소는 뒤쪽 데이터를 옮기고 파일시스템을 동기화한 **뒤** 파티션 끝을 줄이고, 확장은 파티션 끝을 늘리고 동기화한 **뒤** 파일시스템을 확장한다. `necrofs`는 디스크·이미지 섹터에만 기록하고(`sync_all()`), OS 커널에는 알리지 않는다(`BLKPG`, `BLKRRPART`, `IOCTL_DISK_UPDATE_PROPERTIES` 미호출). OS가 새 배치를 인식하게 하려면 디스크를 다시 연결하거나 OS 도구(`partprobe` 등)를 실행하세요.
- **안전장치**: 가상 디스크 컨테이너(`READONLY_CONTAINER`), 더러운 파일시스템(`DIRTY_FILESYSTEM`), 공간 부족(`INSUFFICIENT_SPACE`), 겹침 확장(`OVERLAPPING_PARTITION`), 시스템·부팅 디스크(`SYSTEM_DISK`, 종료 22), 마운트된 디스크·파티션(`LIVE_SOURCE`, 종료 22), `--agent` 원본 쓰기(`HUMAN_REQUIRED`, 종료 22)를 거부하며, 쓰기 전 검증된 `.nfpart` 백업을 자동 생성한다(`necrofs part restore-backup`으로 바이트 단위 원복 가능).
