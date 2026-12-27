# 이미지 작업 절차

사람은 `necrofs tui`로 같은 일을 두 칸 화면에서 할 수 있다. 터미널이 필요하며 에이전트 모드에서는 거부한다. 화면 언어는 보고서와 파일을 바꾸지 않는다.

복구할 디스크는 보통 마운트되어 있지 않고, necrofs도 마운트를 요구하지 않는다. 디스크의 바이트를 직접 읽으며, 운영체제가 Ext나 그 파티션을 알고 있을 필요가 없다. Linux, macOS, Windows에서 같은 방식으로 동작한다.

1. `necrofs devices`(또는 `necrofs devices --usb`)로 디스크 목록을 본다. 목록은 운영체제가 제공하는 정보로 만들며 아무 장치도 열지 않는다. 각 줄에 `source` 경로, `bus`(usb, sata, nvme 등), `class`, `external`, 모델, 일련번호, 크기가 있다. 이 값은 이름의 모양이 아니라 운영체제 정보에서 온다. Linux의 `sdX`는 USB일 수도 SATA나 SAS일 수도 있다. `necrofs devices --watch`는 디스크를 꽂거나 뺄 때마다 한 줄씩 알린다.
2. `necrofs devices --source disk.img`로 디스크나 디스크 전체 이미지의 안쪽을 본다. 읽기 전용으로 열어 파티션 표(MBR 또는 GPT)와 파일시스템 표지를 디스크 자체의 바이트에서 읽는다. 각 구간에 `fs`(ext2, ext3, ext4, lvm, raid, encrypted, 그 밖의 이름, unknown), `start`, `length`, 그리고 그 구간을 고르는 인자 `select`가 있다. 표가 없거나 깨졌으면 슈퍼블록으로 Ext 파일시스템을 찾는다. 디스크 전체를 찾으려면 `--deep-search`를 붙인다.
3. 고른 구간을 모든 명령에 그대로 준다. `necrofs inspect --source disk.img --partition 2 --json` 또는 `necrofs scan --quick --source disk.img --offset 2097152`. 파일시스템 하나만 담은 이미지는 고를 필요가 없다. 디스크 전체를 구간 없이 주면 REGION_REQUIRED로 끝나며 고를 수 있는 구간을 알려 준다.

장치 경로: Linux는 `/dev/sdb`나 `/dev/disk/by-id/...` 링크, macOS는 `/dev/disk4`나 `/dev/rdisk4`(같은 디스크이며 raw 장치로 읽는다. sudo 필요), Windows는 관리자 터미널에서 `\\.\PhysicalDrive1` 또는 `E:` 같은 드라이브 문자(디스크와 시작 위치로 바꿔 읽는다). 다시 꽂으면 장치 이름과 번호가 바뀌므로 목록을 새로 본다. 다시 꽂은 디스크가 전에 본 디스크인지는 보고서를 저장해 두고 `necrofs devices --source disk.img --same-as report.json`으로 확인한다. same, different, unsure 중 하나로 답한다. macOS와 Windows의 장치 직접 읽기는 새 기능이다. 같은 종류의 기계에서 확인하기 전에는 이미지로 작업하기를 권한다.

읽는 도중 디스크가 빠지면 종료 코드 23으로 멈추고, 읽지 못한 부분을 복구했다고 보고하지 않는다. 다시 연결하고 같은 명령을 다시 실행한다. 원본은 읽기 전용으로만 연다.

원본의 쓰기를 멈추고 디스크를 마운트하지 않은 채로 둔다. 디스크를 직접 읽거나 이미지를 읽고, 이미지라면 SHA-256을 기록한다. 전체 디스크 안의 파일시스템 하나는 바이트 구간으로 고른다. 예: `necrofs scan --quick --source disk.img --offset 1048576 --length 67108864`. 전체 검사가 끊기면 같은 바이트에 같은 명령을 다시 실행할 때 `<카탈로그>.progress`에서 이어 간다. 크기·섹터 크기·내용이 다른 디스크면 그 명령이 바로 멈추고, 같아 보이는 디스크도 전체 해시가 맞아야 이어 간다. 진행 파일을 도구가 대신 지우는 일은 없다. 디스크가 빠지면 종료 23(SOURCE_GONE)으로 끝나고 배드 섹터로 기록하지 않는다. 별도 저장소에 복구한다. doctor로 권한과 공간을 점검하고, 보고가 `ready: true`일 때만 다음으로 간다. 원본이 쓰이는 중이면 `ready: false`와 이유(`not_ready`)가 나오며 doctor는 그래도 0으로 끝난다. inspect로 원본을 확인한다. plan으로 명령을 검토하고 scan, timeline, filter, dump 순서로 진행한다. 출력 해시를 삭제 전 자료와 비교하고 원본 해시를 다시 확인한다.

먼저 훑어보려면 `necrofs scan --quick --source copy.img --json`을 실행한다. 빠른 검사는 저널과 저널이 가리키는 메타데이터, 후보의 내용만 읽는다. 마운트하지 않은 원본은 저널이 아직 반영되지 않은 상태가 정상이다. 커밋된 블록을 메모리에서만 겹쳐 읽고 원본에는 아무것도 쓰지 않는다. 카탈로그를 열거나 만들지 않는다. 결과의 `scan_kind`는 `quick`이고 `not_examined`에 보지 않은 것(원본 해시, 고아 지도, 빈 공간 탐색)이 나온다. 이것까지 보는 것이 기본값인 `necrofs scan --full --source copy.img --catalog case.sqlite`다. 빠른 검사에서 삭제 파일이 0개여도 복구할 것이 없다는 뜻이 아니다. `next_actions`에 나온 전체 검사를 실행한다.

전체 검사는 빈 공간에서 파일을 많아야 4096개, 합계 1 GiB까지 추정한다. 보고에 LIMIT REACHED가 나오거나 `limits_reached`가 차 있거나 FREE_SPACE_LIMIT_REACHED 경고가 있으면 전부를 나열한 것이 아니다. `--max-inferred-files`나 `--max-inferred-bytes`를 올리고 다른 `--catalog`로 다시 검사한다. 예: `necrofs scan --source copy.img --catalog case2.sqlite --max-inferred-files 100000 --max-inferred-bytes 64GiB`. 저널로 뒷받침되는 파일에는 한도가 없다.

결과는 `deleted_files`(삭제된 파일)와 `previous_versions`(지금도 있는 파일의 옛 블록 지도)를 따로 센다. 각각 이름이 남은 수, 합계 바이트, 상태별 개수, 손상 의심 수가 나온다. 최근 삭제 시각(유닉스 초)과 용량 상위 5개도 나온다. 손상 의심 비율은 할당 충돌이나 0으로 비워진 흔적이 있는 후보의 비율이다. 후보가 없으면 비율과 삭제 시각은 `null`이다. 일반 실행의 진행률은 표준 오류에, `--agent`의 진행 사건은 표준 출력에 기록된다.

에이전트 모드에서는 표준 출력의 JSON을 한 줄씩 읽고 마지막 result의 ok와 exit_code를 확인한다. 각 파일의 ok는 manifest에서 별도로 확인한다. plan은 파일을 만들지 않는다. 검토한 steps의 argv를 셸 없이 그대로 전달할 수 있다. --force-live, --allow-same-device, --no-verify-hash, --i-understand-this-erases는 종료 22와 needs_human으로 거절한다.

```sh
necrofs doctor --source copy.img --target restored
necrofs --agent plan --source copy.img --target restored
necrofs filter --source copy.img --catalog case.sqlite --filter status:partial
```

`necrofs inspect --source copy.img --json`으로 구조와 위험 신호를 읽는다. inspect는 표준 출력과 오류 출력만 사용한다. --target, --catalog, --log, --plugin-work-dir로 예정된 경로를 검사한다. SQLite 부속 파일도 검사한다. 종료 20이면 저장 위치를 바꾼다. 쓰기 가능하거나 상태를 판단할 수 없는 원본은 종료 코드 22로 끝나며, 메시지에 마운트마다 이유와 사용자가 할 수 있는 일이 나온다. 이미 읽기 전용으로 마운트된 파일시스템은 READ_ONLY_MOUNT 경고와 함께 읽는다. 일반 이미지에는 원래 하드웨어 정보가 없으므로 discard 지원 여부는 알 수 없음으로 표시한다.

현재 트리와 외부 목록을 대조하려면 `necrofs inspect --source before.img --live-tree --json`을 사용한다. inode 크기까지 내용을 읽어 해시하고 빈 구간과 미기록 extent는 0으로 처리한다. 경로의 비ASCII·제어·퍼센트 바이트는 %HH로 표현한다. 시각은 유닉스 초다. 읽기 오류가 있으면 해시가 없을 수 있다. 대형 이미지에서 구조 정보만 보려면 --live-tree를 생략한다.

`necrofs journal --source deleted.img --json`은 커밋 누락·체크섬 오류를 포함한 전체 저널을 읽는다. `necrofs timeline --source deleted.img --csv`는 삭제 사건을, `--json`은 블록 지도와 세대·이름 근거도 출력한다. 타임라인만으로 데이터 생존 여부를 확정할 수 없다.

`necrofs scan --source copy.img --catalog /recovery/case.sqlite --json` 후 `necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output`을 실행한다. 카탈로그가 없으면 dump가 먼저 스캔한다. 기본 카탈로그는 현재 디렉터리의 necrofs_catalog.sqlite다. 이미지별로 구분하고 상위 디렉터리를 먼저 준비한다. 출력 경로는 새 디렉터리 또는 빈 디렉터리를 쓴다. --no-preserve-tree는 파일을 한 계층에 두고 --no-verify-hash는 출력 파일 해시 재검사를 생략해 ok를 false로 남긴다. scan·dump --help에 시각·사용자·경로 필터가 있다.

4단계 timeline은 후보 데이터 블록을 읽어 현재 생존 상태도 표시한다. 복구 결과의 SHA-256은 별도로 보관한 삭제 전 해시와 비교할 수 있다. timeline에 이스케이프된 경로가 표시되어도 dump는 파일명의 원래 바이트를 복원한다.

### 파일시스템으로 복구

```sh
necrofs --agent dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --mkfs-option label=RECOVERED
```

블록 장치는 아래의 `/dev/loopN`을 실제 새 대상 경로로 바꾼다. 첫 명령의 장치 경로, 용량, 파일 수를 확인한다.

```sh
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --i-understand-this-erases /dev/loopN
```

이미지와 장치 모두 첫 바이트에서 단일 Ext 파일시스템이 시작한다. 블록 장치는 만든 파일시스템 길이만큼 앞부분을 덮어쓰며 그 뒤의 바이트는 남는다. 더 큰 파일시스템은 `--size`로 지정한다. 이미지의 상위 폴더, 블록 복구의 경우 카탈로그의 상위 폴더에 이미지 예정 크기, 전체 복구 파일과 부가 자료, 같은 파일시스템에 새로 만들 카탈로그를 합친 여유 공간이 필요하다. 블록 장치는 임시 이미지를 검증한 뒤 쓰기 시작한다. 도중에 전원이 끊기면 대상 기록이 불완전할 수 있다. 종료 코드 0을 확인하고 부분 복구 여부는 매니페스트에서 확인한다. [옵션과 용량 계산](../SPEC.ko.md)

### 가상 디스크 컨테이너와 이미지 복제

지원하는 컨테이너 이미지(VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG)는 매직 바이트로 자동 판별되어 `devices --source`, `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, `tui`에서 그대로 읽힌다. 읽기 전용 원본 백업과 안전 복원은 다음과 같이 쓴다:

```sh
necrofs image create --source disk.img --out backup.img
necrofs image create --source disk.qcow2 --partition 1 --out part1.img --map part1.map.json --resume
necrofs image write --source backup.img --target dest.img --dry-run
```

`image write`는 실제 기록에 `--allow-write`와 `--i-understand-this-erases` 둘 다 필요하고, `whole_disk`와 `partition` 범위 일치(`SCOPE_MISMATCH`)를 검사하며, 기본으로 재읽기 SHA-256 검증을 수행한다. `--agent` 모드에서는 무조건 거부된다.

### 생존·삭제 통합 목록과 지정 파일 빠른 검사 (`--only`)

`scan`, `filter`, `dump`와 두 칸 화면은 Ext2/3/4, FAT12/16/32, exFAT, HFS+/HFSX, APFS, NTFS 모두에서 현재 살아 있는 파일(`LIVE`)과 삭제된 파일(`DELETED`), 이전 판(`PREV_VERSION`)을 함께 보여 준다. `--filter kind:live`, `--filter kind:deleted`, `--filter kind:prev`로 종류별로 바로 거를 수 있다.

찾을 경로·파일 이름·무늬를 알고 있으면 `--only`로 전체 원본 해시와 빈 공간 탐색을 건너뛴다(`--catalog` 생략 가능):

```sh
necrofs scan --source copy.img --only /work/report.pdf --json
necrofs dump --source copy.img --only '*.docx' --target /recovery/selected
necrofs plan --source copy.img --only report.pdf --target /recovery/selected
```

맞는 파일이 없으면 `TARGETED_NO_MATCH` 경고를 낸다. 이름 없는 빈 공간 데이터는 `--full` 전체 검사가 필요하다.

## 파티션 테이블 편집 및 오프라인 크기 변경 (읽기 전용 계획·디스크 전용 쓰기)

raw 디스크나 raw `.img` 파일의 GPT/MBR 파티션 테이블과 지원 파일시스템(FAT16/FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, HFS+/HFSX; APFS는 정직하게 거부)을 조회·계획·포맷(FAT16, FAT32, exFAT, Ext4, NTFS)·크기 변경·복구·백업하려면 `part` 하위 명령을 쓴다:

```sh
necrofs part list --source copy.img --json
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run
necrofs part format --source copy.img --partition 1 --fs exfat --out-image formatted.img
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part recover --source copy.img --dry-run
necrofs part backup --source copy.img --out table.nfpart
```

에이전트는 `part list`, `part backup`, `--dry-run` 미리 보기, 원본을 `O_RDONLY`로 유지하는 `--out-image` 사본 작업(`part format --out-image` / `part resize --out-image`)을 실행할 수 있으나 원본 쓰기 플래그(`--allow-write`, `--i-understand-this-erases`)는 무조건 `HUMAN_REQUIRED`(종료 22)로 거부된다. 사람이 직접 기록해도 OS 커널에는 통지하지 않고 디스크 섹터에만 쓴다(`kernel_notified: false`).

## 무결성 검사, 프로 포렌식, 포렌식 컨테이너, 마운트 없는 쓰기

- **무결성 검사·안전 복구**: `check`는 컨테이너를 포함해 GPT/MBR과 6종 파일시스템을 기본 읽기 전용으로 검사한다. `--repair --dry-run`으로 안전한 복구 계획을 미리 보거나 `--repair --out-image NEW_FILE`로 원본을 `O_RDONLY`로 유지한 채 복구 사본을 만든다. 원본 쓰기 플래그는 `--agent`에서 거부된다(종료 22).
- **포렌식 수집(E01·AFF4·스트리밍 압축)**: `image create`는 raw 출력에 `--compress none|zst|gzip`과 `--split BYTES`(별칭 `--segment-size`), E01(EWF v1)에 `--format e01`(선택 `--split`/`--segment-size`, 사건·증거·조사관 메타데이터, MD5·SHA-1·SHA-256), AFF4 v1.0 ZIP64에 `--format aff4`(`--compression stored|deflate|snappy|lz4`)를 지원한다. E01·AFF4는 모든 읽기 전용 명령에서 자동 인식된다.
- **포렌식 선별 분석**: `scan`·`filter`·`dump`가 단일 순회 SHA-256/SHA-1/MD5, 섀넌 엔트로피, MIME 메타데이터를 계산하며 `--hashset`, `--exclude-hashset`, `--grep`, MACB·`atime` 필터, 이상 징후 플래그(`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`)를 지원한다. `timeline --format bodyfile`은 Sleuth Kit 11필드 `mactime` 형식을 낸다. `dump --archive FILE`은 `.tar.zst`/`.tar.gz`/`.tar`를 직접 스트리밍한다.
- **마운트 없는 쓰기(`fs put`, `fs mkdir`, `fs rm`)**: FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX raw 디스크·이미지를 지원한다(APFS·FAT12는 `FS_WRITE_UNSUPPORTED`로 거부, 기본 `--dry-run`, `--agent`에서 `--out-image` 사본 모드 허용, 원본 쓰기 플래그는 종료 22로 거부).
- **두 이미지 포렌식 비교(`diff`)**: `necrofs diff --before before.img --after after.img --blocks --json`는 모든 8종 파일시스템과 지원 컨테이너 형식에서 생성·삭제·수정·이름 변경 파일과 랜섬웨어 의심 항목(엔트로피 급등 또는 접두사 일치 고엔트로피 교체), 선택적 블록 단위 변경 구간을 읽기 전용으로 비교한다(`--agent` 허용).
