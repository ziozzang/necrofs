# necrofs — 명세

이력 기준: 4~5절은 초기 v0.2 아키텍처(v0.1 카빙 설계 대체)를 설명하며, 6.11~6.23절은 v0.7.0까지의 모든 기능을 명세한다. [English](SPEC.md)

- [4. v0.1 명세 정오표](#4-v01-명세-정오표) · [5. 복구 엔진 5종과 증거 융합](#5-v02-아키텍처-복구-엔진-5종과-증거-융합)
- [6.1~6.10 핵심 복구·카탈로그·덤프·에이전트 모드](#6-모듈별-구현-명세-보강)
- [6.11~6.12 교차 OS 원본 선택·두 칸 화면](#611-원본-선택-검사-종류-이어-하기-신규)
- [6.13~6.15 FAT/exFAT, HFS+/HFSX/APFS, NTFS](#613-fat와-exfat-신규)
- [6.16~6.19 `wipe`·컨테이너/`image`·생존+`--only`·`part`/크기 변경](#616-선택-제로필-wipe)
- [6.20 `check`·안전 복구](#620-무결성-검사기와-선택적-안전-오프라인-복구-necrofs-check) · [6.21 `fs` 쓰기](#621-마운트-없는-파일시스템-쓰기-necrofs-fs와-tui-p) · [6.22 프로 포렌식·zstd](#622-프로-포렌식-이상-징후-탐지-bodyfile-스트리밍-압축) · [6.23 E01·AFF4](#623-포렌식-디스크-컨테이너-e01과-aff4)

## 4. v0.1 명세 정오표

아래 표의 수정이 v0.1 본문보다 우선한다. "검증" 열은 근거를 뜻한다: 실험 = 이번에 실제 이미지로 확인, 문서 = 커널 문서와 대조, 기억 = 대조하지 못했으므로 astra가 픽스처로 확인해야 함.

### 4.1 안전성 (원본 훼손 위험)

| v0.1 위치 | 문제 | 수정 | 검증 |
| --- | --- | --- | --- |
| 4.1 `dev_id = st_dev` | 블록 디바이스 노드의 `st_dev`는 devtmpfs 값이라 동일 볼륨 차단이 절대 걸리지 않는다 | 블록 디바이스는 `st_rdev`를 쓰고, 타겟의 `st_dev`와 비교한다 | 기억 |
| 4.2 S\_IFREG 처리 | 이미지 파일을 주면 그 파일이 놓인 디스크를 스캔한다 | `SourceKind::ImageFile` 추가. 일반 파일이고 오프셋 0x438에 0xEF53이 있으면 이미지로 취급한다 | 설계 |
| 3.2 `--catalog` 기본값 | `./necrofs_catalog.sqlite`와 WAL, 로그가 소스 볼륨에 쓰일 수 있다 | 카탈로그, 로그, 플러그인 작업 디렉토리 전부에 타겟과 같은 가드를 적용한다. 위반 시 종료 코드 20 | 설계 |
| 4.2 rw 마운트 | 경고만 하고 진행한다 | 쓰기 가능하거나 상태를 판단할 수 없는 원본은 종료 코드 22로 거부한다. 기본은 마운트하지 않은 디스크를 직접 읽는 것이고, 파일시스템 자체가 읽기 전용으로 마운트된 원본만 예외로 받는다(6.11) | 설계 |
| 4.3 `read_exact` | 불량 섹터 하나로 전체 스캔이 중단된다 | EIO 구간은 0으로 채우고 `bad_ranges`에 기록한 뒤 계속한다 | 설계 |

### 4.2 Ext 구조

| v0.1 위치 | 문제 | 수정 | 검증 |
| --- | --- | --- | --- |
| 5.1 `s_desc_size` 0x160 | 0x160은 `s_flags`다 | 0xFE (u16). 64BIT 플래그가 없으면 값과 무관하게 32 | 실험 (0xFE=64, 0x160=1) |
| 5.1 그룹 수 | `s_first_data_block`을 빼지 않았다 | `(total_blocks - s_first_data_block).div_ceil(blocks_per_group)` | 기억 |
| 5.3 `i_dtime > 0`이면 삭제 inode 활용 | 삭제된 inode에는 extent가 없다 | 디스크상의 삭제 inode는 `dtime`, `uid`, inode 번호 확인용으로만 쓴다 | 실험 |
| 5.3 extent 인덱스 | depth≥1 순회가 정의되지 않았다 | `ext4_extent_idx` 12바이트: `ei_block` u32, `ei_leaf_lo` u32, `ei_leaf_hi` u16, 미사용 u16. 리프 블록도 같은 12바이트 헤더로 시작한다 | 기억 |
| 5.3 inode 필드 | 시각, 소유자, 플래그가 빠졌다 | `i_uid` 0x02, `i_atime` 0x08, `i_ctime` 0x0C, `i_mtime` 0x10, `i_dtime` 0x14, `i_links_count` 0x1A, `i_flags` 0x20 (EXTENTS 0x80000, INLINE\_DATA 0x10000000) | 기억 |
| 5.4 슬랙 스캔 = Tier 2 | 커널 5.13 이상에서는 삭제 엔트리가 0이라 찾을 것이 없다 | 유지하되 보조 증거로 강등한다. 구형 커널 이미지에서만 효과가 있다 | 실험 |
| 5.4 `file_type in {1,2}` | metadata\_csum의 디렉토리 꼬리(inode 0, rec\_len 12, type 0xDE)와 htree 노드를 오판한다 | 꼬리 12바이트는 건너뛰고, dx\_root/dx\_node는 엔트리 스캔 대상에서 제외한다 | 기억 |

### 4.3 JBD2

| v0.1 위치 | 문제 | 수정 | 검증 |
| --- | --- | --- | --- |
| 5.5 `JBD2_FLAG_ESCAPE = 0x0100` | 값이 틀렸다 | ESCAPE 0x1, SAME\_UUID 0x2, DELETED 0x4, LAST\_TAG 0x8 | 문서 |
| 5.5 태그 레이아웃 | 정의가 없다 | 저널 슈퍼블록 `s_feature_incompat`(0x28)로 분기한다. 6.2 참조 | 문서, 실험 |
| 5.5 저널 범위 | 현재 유효 구간만 읽는 것으로 읽힌다 | `s_start`, `s_sequence`와 무관하게 블록 1부터 끝까지 전부 스캔한다 | 실험 |
| 5.5 디렉토리 블록 식별 | "디렉토리 영역"이라는 것은 없다 | 6.2의 구조 검증 휴리스틱으로 판정한다 | 설계 |

### 4.4 포맷 분석기

| v0.1 위치 | 문제 | 수정 | 검증 |
| --- | --- | --- | --- |
| 6.2 MAT v5 엔디언 | 판정이 반대다 | 바이트 126..128이 `IM`이면 리틀엔디언, `MI`면 빅엔디언. 리틀엔디언 파일의 124..128은 `00 01 49 4D` | 실험 |
| 6.2 small data element | 서술이 모호하다 | 첫 u32의 상위 16비트가 0이 아니면 small: type = 하위 16비트, nbytes = 상위 16비트, 데이터는 다음 4바이트 | 기억 |
| 6.2 압축 변수 | `miCOMPRESSED`(15)를 다루지 않는다. 변수명이 zlib 안에 있다 | `flate2` 의존성 추가. 압축 스트림의 끝과 검사합까지 확인하고, 내부 miMATRIX 이름을 읽기 위해 앞 4 KiB만 보관한다. 파일 길이 합산은 압축 요소의 nbytes로 한다 | 실험 (128+8+1358=1494) |
| 6.2 MAT v7.3 | 512바이트 유저블록 때문에 HDF5 시그니처는 오프셋 512에 있다 | 블록 시작이 `MATLAB 7.3 MAT-file`이고 off+512에 HDF5 시그니처가 있으면 v7.3. 순수 HDF5는 0, 512, 1024, 2048을 탐색한다 | 문서, 픽스처 필요 |
| 6.2 HDF5 EOF 오프셋 | v1을 0x30으로 적었다 | v0: 0x28, v1: 0x2C, v2/v3: 0x1C (오프셋 크기 8 기준). EOF 필드는 유저블록을 포함한 HDF5 데이터 끝의 절대 위치다 | HDF5 명세·5단계 시험·D27 |
| 6.1 `.npy` | object dtype(`O`)과 구조체 dtype(descr가 리스트)의 크기를 계산할 수 없다 | `size_known=false`로 두고 저널 extent가 있을 때만 정확 복구로 분류한다 | 설계 |
| 6.3 종료 경계 조건 3 | NUL이 든 블록 직전에서 끊어 모든 텍스트 파일의 마지막 블록이 잘린다 | 마지막 블록은 첫 NUL 직전까지 포함한다. 그 뒤가 블록 끝까지 전부 0일 때만 정상 종료로 본다 | 설계 |

### 4.5 CLI

| v0.1 위치 | 문제 | 수정 |
| --- | --- | --- |
| `--preserve-tree`, `--verify-hash` | 기본 true 플래그는 끌 방법이 없다 | `--no-preserve-tree`, `--no-verify-hash`로 바꾼다 |
| `dump` | 카탈로그가 없을 때의 동작이 없다 | 카탈로그가 없으면 `scan`을 먼저 수행한다 |
| `dump --source <마운트 경로>` | 통합 테스트가 라이브 rw 마운트를 스캔한다 | 테스트는 언마운트한 이미지 파일을 소스로 쓴다 |

## 5. v0.2 아키텍처: 복구 엔진 5종과 증거 융합

스캔은 엔진 5개를 신뢰도 순으로 돌리고, 같은 물리 블록을 가리키는 결과를 하나의 후보로 합친다. 앞 엔진이 차지한 블록은 뒤 엔진이 다시 후보로 만들지 않는다.

| 순서 | 엔진 | 입력 | 산출 | 신뢰 등급 |
| --- | --- | --- | --- | --- |
| A | 저널 inode 타임라인 | 저널 속 inode 테이블 블록 사본 | 삭제 전 extent, 크기, 시각, uid | `EXACT_EXTENT` |
| B | 저널 디렉토리 타임라인 | 저널 속 디렉토리 블록 사본 | (inode, 이름, 부모 디렉토리) | 이름 증거 Tier 1 |
| C | 고아 매핑 블록 스캔 | 미할당 영역과 저널의 extent 리프(0xF30A), ext3 간접 블록 | inode 없이 블록 목록만 복원 | `MAPPED_ORPHAN` |
| D | 비트맵 인식 카빙 | 미할당이면서 A\~C가 차지하지 않은 블록 | 시그니처(.npy/.mat/HDF5)와 텍스트 휴리스틱 후보 | `HIGH_STRUCTURAL` / `HEURISTIC` |
| E | 보조 흔적 | git loose object, vim `.swp`, `.pyc`, 셸 히스토리 | 내용 사본 또는 이름 단서 | 종류별 |

처리 순서는 다음과 같다.

1. 소스 해석과 안전 가드, 슈퍼블록과 BGDT 파싱.
2. 저널 전 영역 스캔으로 트랜잭션 목록과 블록 사본 색인 구축.
3. 가상 리플레이 오버레이 구성: 저널이 미반영 상태(`needs_recovery`)면 최신 커밋 사본을 메모리에서만 덮어 현재 메타데이터를 읽는다. 소스에는 절대 쓰지 않는다.
4. 현재 블록 비트맵, 살아 있는 디렉토리 트리, 블록→소유 inode 지도 구성.
5. 엔진 A, B 실행 후 이름 결합.
6. 엔진 C, D, E 실행.
7. 블록 생존 검사: 후보의 각 블록이 지금 미할당인지, 첫 블록 내용이 확장자와 맞는지 확인하고 상태를 매긴다.
8. 이름 증거 융합, 카탈로그 기록.

후보 상태값은 `VERIFIED`(모든 블록 미할당, 내용 일치), `PARTIAL`(일부 블록 재할당됨), `UNVERIFIED`(확인 불가), `TRIMMED_SUSPECT`(블록이 전부 0)로 나눈다. `PARTIAL`도 덤프하되 manifest에 손상 구간을 바이트 범위로 적는다.

거짓 성공을 막는 것이 최우선 품질 기준이다. 내용이 원본과 다를 수 있는 후보에 `ok`를 붙이지 않는다.

## 6. 모듈별 구현 명세 보강

v0.1 본문과 4장 정오표에 더해 아래를 구현한다. 충돌하면 이 장이 우선한다.

### 6.1 안전 계층 (`safety/`)

- 원본은 Linux, macOS, Windows에서 마운트하지 않은 디스크의 바이트를 직접 읽는다. 복구는 커널의 파일시스템 코드나 커널이 알려 주는 파일시스템 종류에 기대지 않는다(D36). 대상은 디스크나 디스크 전체 이미지에 시작 바이트와 길이를 더한 것이며, `devices --source`가 디스크 자체에서 읽어 낸 구간 가운데 `--partition`이나 `--offset`·`--length`로 고른다. 운영체제에 매인 코드는 `safety::platform` 안에만 둔다(docs/PLATFORMS.ko.md). 장치가 사라지면 종료 코드 23으로 끝내며 배드 섹터로 다루지 않는다.
- 소스 종류는 `BlockDevice`, `ImageFile`, 그리고 Linux에서 예외로 받는 `MountedPath`다. 기본은 마운트하지 않은 디스크·파티션·이미지를 직접 읽는 것이고, 권장 순서는 이미지 파일, 언마운트된 장치 순이다. 마운트 경로는 6.11의 예외 조건에서만 받는다.
- 소스는 `O_RDONLY | O_CLOEXEC`로만 연다. 코드베이스 어디에서도 소스 경로에 쓰기 모드 open을 호출하지 않는다. `BlockReader`가 소스에 대한 유일한 입출구다.
- 쓰기 대상(타겟, 카탈로그, WAL, 로그, 플러그인 작업 디렉토리)은 전부 `guard::assert_not_on_source()`를 통과해야 한다.
- 이미지 파일이 소스일 때는 타겟이 그 이미지를 루프 마운트한 파일시스템 안에 있는지도 검사한다.
- 읽기는 1\~4MiB 단위 순차 읽기를 기본으로 한다. 블록 하나씩 `pread`하면 대형 디스크에서 너무 느리다.
- `inspect`는 위험 신호를 출력한다: rw 마운트 여부, `needs_recovery`, discard 지원, `fast_commit`, `inline_data`, `bigalloc`, `meta_bg`, 외부 저널, 암호화(`encrypt`).

### 6.2 저널 엔진 (`fs_ext/jbd2.rs`, `journal/`)

이 모듈이 복구율을 결정한다. 가장 먼저, 가장 공들여 구현한다.

**저널 위치 찾기**

1. 현재 inode 8의 extent를 읽는다.
2. 실패하면 슈퍼블록 `s_jnl_blocks`(0x10C, u32 17개: 저널 inode `i_block` 백업)를 쓴다. 오프셋은 픽스처로 확인한다.
3. 그래도 실패하면 장치 전체에서 블록 선두의 매직 0xC03B3998을 찾아 연속 구간을 저널로 추정한다.

**저널 슈퍼블록 (전부 빅엔디언)**

| 오프셋 | 필드 | 용도 |
| --- | --- | --- |
| 0x0C | `s_blocksize` | 저널 블록 크기 |
| 0x10 | `s_maxlen` | 저널 총 블록 수 |
| 0x14 | `s_first` | 로그 첫 블록 |
| 0x18 | `s_sequence` | 다음 기대 트랜잭션 ID |
| 0x1C | `s_start` | 로그 시작 블록. 0이면 클린 |
| 0x28 | `s_feature_incompat` | REVOKE 0x1, 64BIT 0x2, ASYNC\_COMMIT 0x4, CSUM\_V2 0x8, CSUM\_V3 0x10, FAST\_COMMIT 0x20 |
| 0x30 | `s_uuid` (16바이트) | 체크섬 시드 |

**태그 레이아웃**

| 조건 | 태그 구조 (빅엔디언) | 크기 |
| --- | --- | --- |
| CSUM\_V3 | `t_blocknr` u32, `t_flags` u32, `t_blocknr_high` u32, `t_checksum` u32 | 16 |
| CSUM\_V3 아님, 64BIT | `t_blocknr` u32, `t_checksum` u16, `t_flags` u16, `t_blocknr_high` u32 | 12 |
| CSUM\_V3 아님, 64BIT 아님 | `t_blocknr` u32, `t_checksum` u16, `t_flags` u16 | 8 |

- SAME\_UUID(0x2) 플래그가 없는 태그 뒤에는 UUID 16바이트가 따라온다. 보통 디스크립터의 첫 태그만 해당한다.
- LAST\_TAG(0x8)에서 멈춘다. CSUM\_V2/V3이면 블록 끝 4바이트는 체크섬 꼬리이므로 태그 영역에서 뺀다.
- ESCAPE(0x1)인 데이터 블록은 선두 4바이트를 0xC03B3998로 되돌린 뒤 쓴다.
- 실험에서 ext4 기본값은 incompat 0x13(16바이트 태그), `mkfs.ext3`는 0x1(8바이트 태그)이었다. 두 경로 모두 픽스처가 있어야 한다.

**전 영역 스캔 알고리즘**

1. 저널 블록 1부터 `s_maxlen-1`까지 순서대로 헤더를 읽는다. `s_start`와 `s_sequence`는 범위 결정에 쓰지 않는다.
2. 디스크립터(type 1)를 만나면 태그를 파싱하고, 뒤따르는 N개 블록을 각 태그의 `fs_block_nr` 사본으로 기록한다. 저널 끝에 닿으면 `s_first`로 돌아가 이어 읽는다.
3. 커밋(type 2)에서 `h_commit_sec`(0x30, u64)를 읽어 트랜잭션 시각으로 저장한다.
4. 리보크(type 5)는 `r_count`(0x0C)와 블록 번호 목록을 기록만 한다. 과거 사본 수집에서는 리보크를 적용하지 않는다. 3번 오버레이에서만 적용한다.
5. 디스크립터 없이 떠 있는 블록도 버리지 않는다. 내용 판별로 inode 테이블이나 디렉토리 블록처럼 보이면 `seq=unknown` 사본으로 저장한다.

**낡은 사본 걸러내기**

순환 로그라서 오래된 디스크립터 뒤의 데이터 블록이 새 트랜잭션으로 덮였을 수 있다. 사본마다 신뢰도를 매긴다.

- CSUM\_V2/V3: 태그 체크섬을 검증한다. 시드 = crc32c(\~0, uuid), 값 = crc32c(crc32c(시드, be32 시퀀스), 블록 내용). V3은 32비트 전체, V2는 하위 16비트를 비교한다. `crc32c` 크레이트를 추가한다. 산식은 픽스처에서 전부 일치하는지로 자체 검증한다.
- 체크섬이 없는 저널: 같은 트랜잭션의 커밋 블록이 존재하고, 그 사이에 다른 시퀀스의 헤더가 끼어 있지 않을 때만 `seq` 확정으로 본다.
- 검증 실패 사본은 버리지 않고 `csum_ok=0`으로 저장해 후순위로 쓴다.

**사본 분류**

| 판별 | 조건 | 처리 |
| --- | --- | --- |
| inode 테이블 | `fs_block_nr`이 어느 그룹의 inode 테이블 범위 안 | 블록 안 inode 전부를 파싱해 버전으로 저장. inode 번호 = 그룹×`inodes_per_group` + (블록−테이블 시작)×(블록 크기÷inode 크기) + 인덱스 + 1 |
| 블록·inode 비트맵 | BGDT의 비트맵 블록 번호와 일치 | 버전 저장. 과거 시점의 할당 상태 증거 |
| 디렉토리 블록 | 엔트리 사슬이 블록을 정확히 채움, 각 `rec_len`이 4의 배수이고 8+name\_len 이상, inode가 범위 내 | (inode, 이름, file\_type) 전부 저장. 첫 엔트리가 `.`이면 그 inode가 이 디렉토리 자신 |
| extent 블록 | 선두 0xF30A, `eh_max` = (블록 크기−12)÷12 | 엔트리 저장. 엔진 C 입력 |
| ext3 간접 블록 | u32 배열, 0이 아닌 값이 전부 총 블록 수 미만이고 대체로 증가 | 포인터 목록 저장 |
| 그 외 |  | `data=journal` 모드의 파일 데이터일 수 있다. 블록 번호와 함께 보관 |

**inode 버전에서 삭제 파일 고르기**

1. 같은 inode 번호의 버전을 (seq, 저널 위치) 순으로 정렬한다.
2. `i_generation`(0x64)이 바뀌면 다른 파일로 나눈다. inode 번호는 재사용된다.
3. 한 파일의 버전 중 일반 파일이고 extent가 비어 있지 않은 가장 최신 버전을 복구 기준으로 삼는다.
4. 현재 디스크의 같은 inode가 같은 generation이고 `links_count > 0`이며 extent가 같으면 살아 있는 파일이므로 제외한다.
5. extent가 다르면 덮어쓰기 이전 판이다. `PREV_VERSION` 종류로 후보에 넣는다. 삭제 대신 내용을 덮어쓴 경우를 잡는다.
6. 비워진 버전의 `dtime`과 그 트랜잭션의 커밋 시각을 삭제 시각으로 기록한다.

**extent 해석 시 주의**

- depth≥1이면 리프 블록이 필요하다. 저널 사본, 엔진 C의 고아 리프, 현재 디스크의 해당 블록 순으로 찾는다. 못 찾으면 `EXTENT_TREE_INCOMPLETE`로 두고 찾은 구간만 복구한다.
- 초기화되지 않은 extent(`ee_len > 32768`)와 구멍은 0으로 채운다.
- 출력은 `i_size`에서 자른다.
- `bigalloc`이면 블록이 아니라 클러스터 단위다. v0.2에서는 감지해 경고하고 미지원으로 둔다.

**이름과 경로 결합**

1. 저널 디렉토리 사본에서 대상 inode를 가리키는 엔트리를 찾는다. 그 파일의 생존 구간(생성\~삭제 seq) 안의 사본만 쓴다.
2. 디렉토리 블록의 소유 디렉토리는 블록→inode 지도(현재 트리 + 저널 속 디렉토리 inode 버전)로 찾는다.
3. 부모 경로는 현재 트리에서 먼저 찾고, 디렉토리 자체가 지워졌으면 저널 사본으로 거슬러 올라간다.
4. 하드링크나 rename으로 이름이 여러 개면 전부 `name_evidence`에 남기고 가장 최신 것을 쓴다.

**fast\_commit**

incompat 0x20이면 저널 끝 `s_num_fc_blocks`(0x54) 영역이 TLV 로그다. 기본 mkfs에서는 꺼져 있다. v0.2에서는 감지와 경고만 하고 파싱은 다음 버전으로 미룬다.

### 6.3 타임라인 출력 (신규 서브커맨드)

- `necrofs journal --source <S> [--json]`: 트랜잭션 목록, 각 트랜잭션의 블록 사본과 분류, 체크섬 결과를 출력한다. 디버깅과 테스트 오라클 비교에 쓴다.
- `necrofs timeline --source <S> [--csv]`: 삭제 사건 목록을 출력한다. 열은 커밋 시각, seq, inode, 이름, 경로, uid, 크기, 복구 상태다.
- `scan`, `dump`, `filter`에 `--deleted-after`, `--deleted-before`, `--uid`, `--path-prefix` 필터를 추가한다. 필터 표현식에도 `deleted>=2026-11-28`, `uid:1000`, `engine:journal`, `status:verified`를 추가한다.

### 6.4 엔진 C: 고아 매핑 블록

- 미할당 블록 중 선두가 0xF30A이고 헤더가 타당한 블록을 extent 리프 후보로 모은다. 삭제 시 엔트리가 비워지므로 디스크상 블록은 대개 `eh_entries=0`이다. 저널 사본에서 채워진 판을 찾는 것이 주 경로다.
- ext3: 실험(커널 6.18)에서 삭제 후에도 간접 블록 내용이 제자리에 남았고 저널에도 사본이 있었다. 간접 블록의 첫 포인터가 P일 때, 파일의 직접 블록 12개는 대개 P 바로 앞 12개 블록이다. 이 관계로 inode 없이 파일을 재조립하고 `MAPPED_ORPHAN`으로 표시한다.
- 구형 커널은 간접 블록을 지웠을 수 있다. 결과가 없어도 오류가 아니다.

### 6.5 엔진 D: 비트맵 인식 카빙

- 스캔 대상은 현재 블록 비트맵(오버레이 적용)에서 미할당이고 A\~C가 차지하지 않은 블록이다. `BLOCK_UNINIT`(bg\_flags 0x12의 0x2) 그룹은 전체를 미할당으로 본다.
- 후보의 시작은 블록 경계다. 파일은 블록 경계에서만 시작한다.
- 텍스트: 블록별로 분류한 뒤 인접한 텍스트 블록을 잇는다. 끝은 4.4의 수정된 규칙으로 정한다. UTF-8 멀티바이트가 블록 경계에 걸리는 경우를 허용한다.
- `.npy`, `.mat` v5: 헤더로 계산한 크기만큼의 구간이 전부 미할당이고 다른 후보와 겹치지 않으면 `HIGH_STRUCTURAL`, 아니면 `PARTIAL`로 둔다. 구간 안에 그룹 메타데이터 블록이 끼면 건너뛴다.
- 연속 배치를 가정한 결과에는 항상 `CONTIG_ASSUMED` 표시를 붙인다. 실험에서 200MB 파일은 3조각이었다.

### 6.6 엔진 E: 보조 흔적

- git loose object: 블록 선두가 zlib 헤더(0x78 0x01/0x9C/0xDA)이고 inflate 결과가 `blob <길이>\0`로 시작하면 내용을 꺼낸다. 길이와 SHA-1이 자체 검증 수단이다. `sha1` 크레이트를 추가한다.
- vim `.swp`(선두 `b0VIM`), 에디터의 임시저장 후 rename 방식이 남긴 과거 판은 엔진 D가 같은 파일의 여러 판으로 찾아낸다. 내용 해시로 중복을 묶는다.
- `.pyc`, `.asv`, 히스토리는 v0.1의 Tier 3 그대로 이름 단서로 쓴다.

### 6.7 이름 증거 우선순위 (v0.1의 7.1 대체)

| Tier | 근거 | 가중치 |
| --- | --- | --- |
| 1 | 저널 디렉토리 사본, inode와 generation 생존 구간 일치 | 0.98 |
| 2 | 저널 디렉토리 사본, inode만 일치 | 0.85 |
| 3 | 현재 디렉토리 슬랙의 삭제 엔트리(구형 커널) | 0.80 |
| 4 | 보조 흔적(`.pyc`, `.asv`, 히스토리) | 0.75\~0.92 |
| 5 | 교차 파일 I/O 그래프 | 0.65\~0.88 |
| 6 | 내부 선언(함수명, 변수명, 주석) | 0.50\~0.85 |
| 7 | 오프셋 기반 대체 이름 | 0.10 |

### 6.8 카탈로그 스키마 추가

`candidates`에 열을 추가한다: `engine`, `status`, `ino`, `generation`, `uid`, `mtime`, `deleted_at`, `deleted_seq`, `size_exact`(0/1), `free_block_ratio`, `damaged_ranges_json`, `content_sha256`.

신규 테이블은 세 개다.

- `journal_tx(seq, first_jblk, commit_time, n_blocks, csum_ok)`
- `journal_inode_versions(ino, seq, jblk, generation, mode, uid, size, mtime, ctime, dtime, links, flags, extents_json, csum_ok)`
- `journal_dirents(dir_fs_block, dir_ino, seq, ino, name, file_type, csum_ok)`

대형 디스크 스캔은 블록 그룹 단위 체크포인트를 `scan_progress` 테이블에 남겨 중단 후 재개할 수 있게 한다(6.11). 카탈로그 15판은 `source`에 구간(`region_start`, `region_len`)을, `scan_progress`에 검사 종류·그룹 수·완료 여부·이어 했는지를, `scan_limits`에 빈 공간 탐색의 한도(`max_inferred_files`, `max_inferred_bytes`)를 기록한다.

### 6.9 덤프

- extent 목록 순서대로 읽어 `i_size`까지만 쓴다. 구멍은 0으로 채운다.
- manifest 항목에 `engine`, `status`, `damaged_ranges`, `deleted_at`, 원본 `mtime`을 추가하고, 복구 파일의 mtime을 원본 값으로 맞춘다.
- `status`가 `VERIFIED`가 아닌 항목은 `files/` 대신 `files_partial/` 아래에 둔다.


`dump --target 경로 --target-kind directory|image|block`으로 출력 대상을 지정한다. 기본값은 디렉터리다. 이미지는 새 파일이어야 한다. 블록 장치는 마운트가 해제되어 있고 독점으로 열 수 있어야 한다. 실제 기록 시 `--i-understand-this-erases`에 대상 경로를 글자 그대로 다시 쓴다. `--agent dump`도 덮어쓰기 승인과 해시 재검사 생략을 종료 코드 22로 거부하며 표준 출력에 한 줄씩 NDJSON 이벤트를 쓰고 result로 끝낸다.

`--dry-run [--json]`은 카탈로그나 대상을 만들지 않고 절대 경로·파일 수·최소 용량·예정 크기(바이트)를 출력한다. 복구 파일의 논리 크기, 기본 16 MiB, 경로 요소당 16 KiB, 매니페스트 용량에 여유분 25%를 더하고 MiB 단위로 올림한다. 이미지·블록의 `--size`는 바이트 또는 KiB/MiB/GiB/TiB로 지정하며 추정치 이상, 4 KiB 배수여야 한다. 쓰기 전에 임시 공간과 장치 용량을 검사한다.

기본 ext4와 `--fs-type ext3`을 지원한다. `--mkfs-option`은 `label=이름`(16바이트 이내), `block-size=1024|2048|4096`, `reserved-percent=0..10`을 반복 지정할 수 있다. 일반 파일의 경로 바이트, 크기, 모드, UID/GID, 기록된 접근·수정·상태 변경·생성 시각과 소수초를 보존한다. 상위 폴더는 파일 경로로부터 재구성한다. 이미지와 블록 장치는 기록 후 읽기 전용으로 열어 모든 파일·매니페스트·로그를 검증한다. 검증 불일치는 종료 코드 1, 용량·겹침·마운트·확인 실패는 20이다.

### 6.10 에이전트 지원 모드 (신규)

복구 작업 자체를 AI 에이전트가 수행할 수 있도록, necrofs는 사람용 출력과 별도로 에이전트용 인터페이스를 갖는다. 에이전트가 외부 문서 없이 바이너리만으로 올바른 절차를 밟을 수 있어야 한다.

**설계 원칙**

- 매뉴얼은 바이너리에 내장한다. `docs/agent/*.md`를 `include_str!`로 넣어, 버전과 문서가 어긋나지 않게 한다.
- 에이전트 모드의 출력은 전부 결정적이고 비대화형이다. 프롬프트, 색상, 진행 막대, TUI를 쓰지 않는다.
- 모든 결과에 "다음에 할 일"과 "하면 안 되는 일"을 포함한다.
- 안전 가드는 에이전트 모드에서도 완화되지 않는다. `--force-live`, `--allow-same-device`, `--no-verify-hash`, `--i-understand-this-erases`는 에이전트 모드에서 거부하고, 사람의 확인이 필요하다고 응답한다.

**명령과 플래그**

| 명령/플래그 | 동작 |
| --- | --- |
| `--agent` (전역) | stdout은 NDJSON 이벤트만, stderr는 로그만 출력한다. `--json`, `--quiet`를 함의하고 `ui`는 거부한다 |
| `necrofs agent-guide [TOPIC]` | 내장 매뉴얼을 마크다운으로 출력한다. 주제 없이 실행하면 목차와 표준 절차를 출력한다 |
| `necrofs agent-guide --all` | 전체 매뉴얼을 한 번에 출력한다 |
| `necrofs plan --source <S> [--target <T>]` | 소스를 읽기 전용으로 점검한 뒤 이 상황에 맞는 단계별 명령 목록을 JSON으로 출력한다. 아무것도 쓰지 않는다 |
| `necrofs explain <KEY>` | 종료 코드, 상태값, 신뢰 등급, 엔진, 필터 키, manifest 필드 하나를 상세히 설명한다. 예: `explain PARTIAL`, `explain 20`, `explain name_source` |
| `necrofs schema <NAME>` | `inspect`, `plan`, `event`, `manifest`, `candidate`, `plugin-request`, `plugin-response`의 JSON Schema를 출력한다 |
| `necrofs doctor` | 실행 환경을 점검한다: 권한, 필수 도구, 타겟 여유 공간, 소스의 마운트 상태 |

**`agent-guide` 주제 목록**

| 주제 | 내용 |
| --- | --- |
| `workflow` | 표준 절차 전체: 쓰기 중단, 이미징, `doctor`, `inspect`, `plan`, `scan`, `timeline`, `filter`, `dump`, 검증 |
| `safety` | 절대 금지 사항과 그 이유, 가드가 거부했을 때의 대응 |
| `engines` | 엔진 A\~E의 원리, 각 엔진이 실패하는 조건 |
| `status` | 상태값과 신뢰 등급의 의미, 각각에서 사용자에게 무엇을 말해야 하는가 |
| `filters` | 필터 문법 전체와 예제 20개 |
| `outputs` | 덤프 디렉토리 구조, manifest와 recovery.log 읽는 법 |
| `troubleshooting` | 증상별 원인과 조치: 후보 0건, 전부 `PARTIAL`, 저널 0건, 권한 오류, TRIM 의심 |
| `limits` | 복구할 수 없는 경우와 이를 판정하는 방법 |
| `plugins` | 플러그인 규격과 작성 예제 |
| `exit-codes` | 종료 코드별 의미와 다음 행동 |

**NDJSON 이벤트 형식**

`--agent`에서 모든 명령은 한 줄에 JSON 하나씩 출력하고, 마지막 줄은 항상 `result` 이벤트다.

```json
{"event":"start","command":"scan","version":"0.2.0","schema":1}
{"event":"warning","code":"NEEDS_RECOVERY","message":"...","explain":"necrofs explain NEEDS_RECOVERY"}
{"event":"progress","phase":"journal","done":4096,"total":4096}
{"event":"result","ok":true,"exit_code":0,"summary":{"candidates":6,"verified":6,"partial":0},
 "next_actions":[{"why":"삭제 사건 범위 확인","command":"necrofs timeline --catalog c.sqlite --agent"}],
 "do_not":["소스 볼륨에 파일을 쓰지 말 것","소스를 rw로 마운트하지 말 것"]}
```

- 오류 시에도 `result` 이벤트를 출력한다. `ok:false`, `exit_code`, `error.code`, `error.message`, `error.remedy`, `needs_human`(사람의 판단이 필요한지)을 담는다.
- 이벤트 코드와 필드는 `schema` 버전으로 관리하고, 호환이 깨지는 변경 때만 버전을 올린다.
- `plan`의 각 단계에는 `id`, `command`, `purpose`, `reads`, `writes`, `expected_exit_codes`, `on_failure`를 넣는다.

**`--help` 반영**

- `-h`는 한 화면짜리 요약, `--help`는 상세판으로 나눈다(clap의 `about`/`long_about`, `help`/`long_help`).
- 최상위 `--help`의 `after_long_help`에 다음을 넣는다: 표준 절차 6단계, 안전 규칙 5줄, 종료 코드 표, 그리고 "AI 에이전트는 `necrofs agent-guide`를 먼저 실행할 것"이라는 안내.
- 각 서브커맨드 `--help`에는 목적, 읽는 것과 쓰는 것, 선행 조건, 옵션별 기본값과 단위, 예제 3개 이상, 종료 코드, 관련 `agent-guide` 주제를 넣는다.
- 옵션 도움말에는 기본값, 단위, 허용 범위, 잘못 쓰기 쉬운 점을 적는다. 예: `--max-data-size`는 바이트 단위이고 0은 무제한이다.
- 인자 없이 `necrofs`만 실행하면 요약 도움말과 `agent-guide` 안내를 출력하고 종료 코드 2를 반환한다.

**검증**

- 모든 서브커맨드의 `--help` 출력을 스냅샷 테스트(`insta`)로 고정한다. 옵션을 바꾸고 도움말을 안 고치면 테스트가 깨진다.
- `agent-guide`에 나오는 모든 명령 예제를 추출해 실제로 파싱되는지 검사하는 테스트를 둔다.
- `explain`은 코드에 정의된 모든 종료 코드, 상태값, 이벤트 코드에 대해 항목이 있는지 검사한다.
- 고정 이미지 S1에서 `plan`이 낸 명령을 순서대로 실행하면 복구가 끝까지 성공하는지 검사한다.

### 6.11 원본 선택, 검사 종류, 이어 하기 (신규)

**기본은 마운트하지 않은 디스크를 직접 읽는 것이다.** 복구할 파티션은 마운트하지 않은 채로 시작하는 것이 정상이다. 도구는 디스크의 바이트를 스스로 해석하며 커널의 파일시스템 코드나 커널이 알려 주는 파일시스템 종류에 기대지 않는다. 마운트를 요구하거나 권하지 않는다. 저널이 아직 반영되지 않은 상태가 흔적이 가장 많은 정상 상황이다. 커밋된 저널 블록은 메모리에서만 겹쳐 읽고 원본에는 쓰지 않는다.

- 대상은 「디스크(또는 전체 디스크 이미지) + 시작 바이트 + 길이」다. `--source <디스크나 이미지> --partition <번호>`, 또는 `--offset <바이트> [--length <바이트>]`. 여는 길은 `disk::Selection::open` 하나다. 파티션 장치 파일이 없어도, 파티션 표가 깨져도 그 구간을 연다. `--length` 없이 `--offset`만 주면 거기서 시작하는 파일시스템의 끝까지다. 검사는 구간 밖의 바이트를 읽지 않는다. 카탈로그와 진행 파일은 구간을 기록하고, 구간이 다르면 거부한다.
- 안전 판단은 디스크 전체를 쓰는 모든 것을 본다(Linux: 파티션, 상위 디스크, dm·md, loop. macOS: 그 디스크의 마운트된 매체 전부와, 그 디스크의 파티션에 담긴 APFS 볼륨. Windows: 그 디스크에 조각이 있는 모든 볼륨). 같은 디스크의 다른 부분이 쓰이는 중이면 고른 구간과 겹칠 수 없음이 장치 정보로 증명될 때만 받고 `SAME_DISK_IN_USE`로 알린다. 관계를 알 수 없으면 겹친다고 본다. 같은 디스크의 다른 파티션에 내보내는 것도 같은 기준으로 판단하고 `SAME_DISK_OUTPUT`으로 알린다.
- 마운트된 원본은 예외 경로다. 파일시스템 자체가 읽기 전용(리눅스 mountinfo의 super options가 `ro`, macOS의 읽기 전용 마운트 플래그, Windows의 읽기 전용 볼륨 플래그)일 때만 받는다. 마운트 지점만 읽기 전용인 것(읽기 전용 bind)은 거부한다. 하나라도 쓰기 가능하거나, 기록을 읽을 수 없거나, 커널에는 활성인데 이 프로세스에 마운트가 보이지 않으면 종료 코드 22로 거부하고 어디가 왜 그런지와 사용자가 직접 할 수 있는 일을 알려 준다. 도구는 언마운트·재마운트를 하지 않는다. 받아들인 읽기 전용 마운트에는 `READ_ONLY_MOUNT` 경고를 남긴다(붙일 때 저널이 재생되어 흔적이 줄었을 수 있다).
- 읽는 단계 사이와 끝에 원본을 다시 본다(장치 정체, 크기, 마운트 상태, 첫 슈퍼블록의 바이트). 달라졌으면 멈추고 결과를 내지 않는다. 전체 검사는 시작과 끝의 전체 해시도 비교한다.
- 판정은 운영체제와 무관한 자료형(`safety::access`의 `Use`, `Writable`, `Access`, `judge`, `recheck`, `warnings`)으로 한다. Linux·macOS·Windows 계층은 「이 저장소를 쓰는 것들」의 목록만 채우고, 세 곳 모두 같은 규칙과 같은 문구를 쓴다. 보고에는 이 목록이 `source_state.uses`로 나온다.
- `doctor`는 끝까지 진단한다. 원본이 쓰이는 중이면 종료 코드 0으로 끝내고 보고에 `ready: false`와 이유(`not_ready`)를 넣는다. 다른 명령은 그런 원본을 종료 코드 22로 거부한다.
- `scan --quick`은 저널만 읽는다. `scan --full`(기본값)은 원본 해시, 저널, 고아 지도, 빈 공간 전체를 본다. 둘은 함께 쓸 수 없다. 결과에 `scan_kind`와 `not_examined`(보지 않은 것)를 담는다. 빠른 검사의 0건은 「복구할 것이 없음」이 아니며 전체 검사 명령을 안내한다.
- 전체 검사는 블록 그룹 경계마다 탐색 상태를 `<카탈로그>.progress`의 `scan_progress`에 남긴다. 이 파일은 디스크도 기억한다: 모델, 일련번호, 크기, 섹터 크기, 구간 앞 1 MiB의 해시. 같은 명령을 다시 실행했을 때 확실히 다른 디스크면 바로 멈추고, 그 밖에는 원본 바이트(전체 SHA-256), 구간, 탐색 한도가 모두 같을 때만 이어 간다. 그렇지 않으면 멈춰 그 파일을 알려 주며, 파일을 지우지 않는다. 끊은 검사와 한 번에 한 검사의 카탈로그는 같아야 한다. 벽시계 시간 한도는 없다.
- 빈 공간 탐색은 파일을 많아야 `--max-inferred-files`개(기본 4096), 합계 `--max-inferred-bytes`바이트(기본 1 GiB)까지 추정한다. 한도에 닿으면 경고(`FREE_SPACE_LIMIT_REACHED`), 보고와 매니페스트의 `limits_reached`, 터미널에 알린다. 카탈로그는 한도를 기록한다(`scan_limits` 표의 `max_inferred_files`, `max_inferred_bytes`). 한도에서 멈춘 카탈로그는 더 높은 한도를 요청받아도 다시 쓰거나 덮어쓰지 않고, 다른 카탈로그를 요구한다.
- 첫 슈퍼블록이 깨졌으면 백업 슈퍼블록으로, 그룹 기술자가 깨졌으면 백업 기술자로 이어 가고 무엇을 썼는지 결과에 남긴다. `devices --source`가 백업 사본으로만 위치를 찾은 파일시스템(`PRIMARY_SUPERBLOCK_MISSING`)도 거기 나온 `--offset`과 `--length`로 같은 방식으로 읽는다. 백업 기술자의 할당 표시는 낡았을 수 있으므로 이때는 어떤 파일도 검증 성공으로 내지 않는다.
- 읽기에 실패한 덩어리는 섹터 단위로 다시 읽고, 섹터마다 정해진 횟수만 다시 시도한 뒤 못 읽은 구간을 기록하고 계속한다. 그런 구간이 있으면 파일을 검증 성공으로 내지 않는다. 장치가 빠진 것은 배드 섹터로 기록하지 않고 `SOURCE_GONE`과 종료 코드 23으로 멈춘다. 읽기가 실패할 때마다 장치가 아직 있는지 세 운영체제 모두에서 장치에 묻는다. 다시 꽂은 디스크는 이름이 아니라 신원과 내용(전체 해시와 구간)으로 같은지 판단한다.

### 6.12 두 칸 화면

`necrofs tui [--source 원본] [--lang auto|en|ko]`, 또는 터미널에서 인자 없이 실행한 `necrofs`가 두 칸 화면을 연다. 에이전트 모드와 터미널이 아닌 곳에서는 거부한다.

1. **대상.** 왼쪽 칸은 연결된 디스크(모델, 크기, USB)를 보이고, 이미지 파일이나 직접 적은 경로를 연다. 오른쪽 칸은 고른 디스크를 직접 읽어 찾은 구간, 표에 없는 ext 파일시스템, 빈 공간을 보인다. 아무것도 마운트하지 않는다. 쓰이는 중이거나 권한이 더 필요한 디스크도 숨기지 않고 이유와 다음 할 일을 보인다. 새로 꽂은 디스크는 커서를 옮기지 않고 나타난다.
2. **검사.** 빠른 검사는 저널을, 전체 검사는 빈 공간까지 읽고 원본 해시를 계산한다. 단계, 진행, 지난 시간, 속도, 찾은 파일 수, 못 읽은 구간 수를 보인다. 남은 시간은 고르게 읽는 단계에서만 보인다. Esc를 누르면 물어본 뒤 멈춘다.
3. **파일.** 지워진 파일을 폴더나 전체 목록으로, 복구할 폴더와 나란히 보인다. 표시, 정렬, 찾기, 거르기(시각, 사용자, 상태, 찾은 방법, 이름)를 할 수 있다. 상태는 색만이 아니라 글자로 적는다.
4. **추적.** 저널 순서로 삭제 사건을 보이고, 고른 파일의 옛 판, 이름의 근거, 손상 구간, 디스크 위치를 보인다. 고른 파일과 표시는 파일 목록과 함께 쓴다.
5. **미리보기.** 글 또는 16진수. 손상 구간과 0으로 채운 구간을 표시한다. 제어 문자는 터미널로 내보내지 않는다.
6. **복구.** 전체 검사 뒤에만, 새 폴더나 빈 폴더로만 한다. 결과는 검증됨, 일부, 미확인을 나눠 세고 manifest 위치를 알린다.

디스크가 빠지면 일을 멈추고, 읽지 못한 내용을 결과에 넣지 않으며, 같은 디스크를 기다린다(D85). 지금 대상은 모든 화면에 보인다. F키, F키마다 정한 글자, Esc 뒤 숫자가 같은 일을 한다. 오류, 신호, 비정상 종료 뒤에도 터미널을 되돌린다.

화면 언어는 시스템을 따르고 그 밖에는 영어다. 보고서와 파일은 언어에 따라 달라지지 않는다(D88, D89).

### 6.13 FAT와 exFAT (신규)

FAT12, FAT16, FAT32, exFAT은 Ext 엔진 옆의 `src/fs_fat`이 읽는다. 원본 고르기, 안전 확인, 목록 파일, 꺼내기, 화면은 Ext와 같은 것을 쓴다. 구조는 docs/ONDISK.ko.md에, 이유는 D97~D106에 있다.

- **알아보기.** 부트 섹터, 또는 섹터 6의 FAT32 예비 부트 섹터나 섹터 12의 exFAT 예비 부트 영역이 D103의 확인을 통과하면 FAT·exFAT으로 본다. `devices`는 `fat12`, `fat16`, `fat32`, `exfat`으로 나열하고 읽을 수 있다고 적는다. 종류는 클러스터 수로 정하고 종류 글자는 믿지 않는다.
- **표.** 거울 FAT 사본을 모두 읽어 합친다(D98). exFAT의 사용 여부는 비트맵으로 정하고 살아 있는 파일과 견준다. exFAT 부트 체크섬을 확인하고, 주 영역이 틀리면 예비를 쓴다. 이름 해시를 확인하려고 대문자 표를 읽고 그 체크섬도 확인한다.
- **훑기.** 루트부터 모든 폴더를 한 번씩 읽는다. 지운 폴더도 첫 클러스터가 아직 비어 있고 폴더 모양이면 읽는다(D102). 연결은 끝 표시, 빈·불량·범위 밖 항목, 고리, 허용 길이에서 멈춘다. 한도는 D104에 있다. 읽을 수 없거나 망가진 폴더는 경고가 된다.
- **후보.** 크기가 있고 첫 클러스터가 올바른 지운 파일마다 한 줄을 만든다. 엔진 `directory`, 종류 `DELETED`, `confidence`는 D97의 RECORDED_RUN이나 HEURISTIC과 그 플래그, `name_status`는 체크섬으로 확인된 이름만 verified(D100), `mtime`은 항목 값(D101), `ino`·`uid`·`deleted_at`·`deleted_seq`는 없음, `details`에 찾은 방법, `reused_by`에 지금 그 클러스터를 쓰는 살아 있는 파일(D99). 구간은 클러스터 단위다. `physical`은 클러스터 번호, `logical`은 파일 안의 클러스터 순번이며, 화면의 블록 크기는 클러스터 크기다.
- **상태.** VERIFIED는 없다. 필요한 클러스터를 다시 쓰고 있거나 볼륨 밖이면 PARTIAL(0으로 채움), 모든 바이트가 0이면 TRIMMED_SUSPECT, 그 밖에는 읽지 못한 섹터가 있어도 UNVERIFIED다.
- **명령.** `scan --quick`은 원본 해시도 목록 파일도 없이 폴더를 읽고 지운 파일을 하나씩 확인한다. `scan --full`(기본)은 앞뒤로 원본을 해시하고 같은 목록 파일(15판)을 저널 표를 비운 채 쓴다. 보고서에는 `filesystem`과 `journal: false`가 붙는다. `filter`, `dump`, 화면은 Ext와 같이 읽는다. `dump`는 볼륨을 다시 읽고, 바이트·상태·손상 구간이 목록 파일과 다르면 내놓지 않는다. `inspect`는 구조, 쓴 부트 섹터, FAT 사본끼리 다른 항목 수, `--live-tree`이면 살아 있는 파일마다 SHA-256이나 연결이 멈춘 이유를 알린다. `journal`과 `timeline`은 `NO_JOURNAL`만 알린다. `plan`에는 timeline 단계가 없다.
- **원본 변화.** 읽는 단계 사이에 Ext 슈퍼블록 대신 범위의 처음 64 KiB(부트 섹터, FSInfo, FAT 앞부분, exFAT 볼륨 플래그)를 살핀다.

### 6.14 macOS 파일시스템: HFS+, HFSX, APFS (신규)

HFS+, HFSX, APFS는 `src/fs_mac`이 같은 원본 선택·안전 검사·목록 파일·꺼내기·화면 경로로 읽는다. 구조는 `docs/ONDISK.ko.md`에, 결정은 D108~D113에 있다.

- **HFS+·HFSX.** 주·예비 볼륨 헤더(`H+` v4 / `HX` v5, HFS 래퍼 오프셋, 끝에서 1024바이트 앞 예비 헤더), MSB 우선 할당 비트맵, Extents Overflow B-tree, Catalog B-tree(UTF-16BE, 대소문자 무시·구분), `HFS+ Private Data/iNode<N>` 하드 링크, 리소스 포크(`.rsrc`, `RESOURCE_FORK`). 원형 저널 전체를 훑어 TN1150 검사합이 맞는 삭제 전 목록·조각 기록을 꺼낸다(온전하고 미할당이면 `EXACT_EXTENT`·`VERIFIED`, 덮였으면 `PARTIAL`+`reused_by`, 모두 0이면 `TRIMMED_SUSPECT`, 덮임·손상·미사용은 `JOURNAL_WRAPPED`·`JOURNAL_DAMAGED`·`NO_JOURNAL`로 정직하게 보고).
- **APFS.** Fletcher-64 검사합을 통과한 `NXSB`, 체크포인트 링, `omap_phys_t`, `APSB`, FS-tree, 복제(`CLONED_EXTENT`), 투명 압축(`com.apple.decmpfs`: zlib 3/4, LZVN 7/8, LZFSE 11/12). 정직한 3단계 근거: `SNAPSHOT`(가장 높음, `engine:snapshot`), `CHECKPOINT`(높음, `engine:checkpoint`), `MAPPED_ORPHAN`(중간, `engine:orphan`, 절대 `VERIFIED` 아님).
- **유니코드 정규화.** macOS가 아닌 환경(Linux, Windows)에서는 NFD 분해형 이름을 NFC 완성형으로 합친다(`D113`). macOS에서는 디스크 원래 형식을 유지한다.
- **암호화.** 암호화된 APFS 볼륨은 `ENCRYPTED_APFS`로 정직하게 거부한다. 비밀번호 해제는 이번에 넣지 않았다. 애플 실리콘 맥 내장 SSD처럼 하드웨어로 묶인 암호화는 떼어 낸 디스크로는 풀 수 없다.

### 6.15 NTFS (신규)

NTFS 볼륨은 Ext·FAT/exFAT·HFS+/APFS 옆의 `src/fs_ntfs`가 읽으며 같은 원본 선택, 안전 검사, 카탈로그(15판), 덤프(`recover::stage` / `recover::publish`), 두 칸 화면을 쓴다. 구조는 docs/ONDISK.ko.md에, 결정은 D114~D118에 있다.

- **인식과 암호화.** `"NTFS    "` 부트 섹터(손상 시 볼륨 마지막 섹터의 예비 부트 섹터)로 검증한다. `devices`는 `ntfs`(읽기 가능)로 나열한다. BitLocker(`-FVE-FS-`)는 `encrypted`(읽기 불가)로 두고 직접 열면 `BITLOCKER_ENCRYPTED`로 거부한다. EFS 암호화 속성(`$EFS`, `FILE_ATTRIBUTE_ENCRYPTED`, `ATTR_FLAG_ENCRYPTED`)은 암호문을 평문처럼 내보내지 않고 정직하게 알린다.
- **메타데이터와 스트림.** `$MFT`(조각난 `$MFT` 포함, 0~3번 기록은 `$MFTMirr` 대체), USA 픽스업(512바이트 보폭, `FIXUP_MISMATCH`), `$Bitmap`, `$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST` 확장 기록, `$FILE_NAME`(UTF-16LE, DOS 8.3보다 Win32+DOS/Win32/POSIX 우선), 디렉터리 B+트리 인덱스(`$INDEX_ROOT`/`$INDEX_ALLOCATION`), resident·non-resident `$DATA`(sparse, 순수 Rust LZNT1 압축 해제, 이름 있는 ADS `file:stream`), `$Extend\$UsnJrnl:$J`(V2/V3, 앞쪽 sparse 0 구간 건너뜀), `$LogFile`(`RSTR`/`RCRD`, 덮어쓰기 감지, 삭제 opcode 표본)을 읽는다.
- **확실도와 상태.** 엔진 `mft`(`filter engine:mft`). Ext 방식 `VERIFIED`는 절대 거짓으로 붙이지 않는다. 확실도는 `MFT_RESIDENT`(온전한 MFT 기록 내 inline 데이터), `RECORDED_RUN`(`$UsnJrnl:$J`나 `$LogFile` 보강 non-resident 구간), `HEURISTIC`(미보강 구간, `UNCORROBORATED_RUN`·`LOW_CONFIDENCE`)이다. 재사용 클러스터는 `PARTIAL`과 `damaged_ranges`·`reused_by`, 비-sparse 전부 0 파일은 `TRIMMED_SUSPECT`다.
- **명령.** `inspect --live-tree`는 마운트 없이 살아 있는 파일과 ADS의 SHA-256(EFS는 `EFS_ENCRYPTED`)을 낸다. `journal`은 `$LogFile`·`$UsnJrnl:$J` 요약을, `timeline`은 `$UsnJrnl` 보강 삭제 기록을 시간순으로 낸다. `scan --quick`은 해시·카탈로그 없이, `scan --full`은 앞뒤 해시와 카탈로그 15판으로 저장한다. `plan`은 `timeline` 단계를 유지하며 `filesystem: "ntfs"`를 적는다.

### 6.16 선택 제로필 (`wipe`)

- **격리와 안전장치.** 기존 모든 읽기 명령은 엄격히 `O_RDONLY`를 유지한다. 선택 소거는 전용 `necrofs wipe --source <PATH> [--partition|--offset/--length] [--match|--target-path|--path <GLOB>]... [--out-image <NEW_FILE>] [--clear-journal] [--dry-run] [--allow-write] [--i-understand-this-erases] [--json]`에서만 수행한다. 기본은 `--dry-run`(0바이트 쓰기)이다. 원본 직접 쓰기는 `--allow-write`와 `--i-understand-this-erases` 둘 다 필수이며, 읽기 전용 마운트를 포함한 마운트된 볼륨(`LIVE_SOURCE`, 종료 코드 22)과 `--agent` 모드(`HUMAN_REQUIRED`, 종료 코드 22)를 무조건 거부한다. 결정은 D119~D122에 있다.
- **사본 정제 모드.** `--out-image <새 파일>`은 원본을 `O_RDONLY`로만 읽고, 지정 파일 기록만 비운 새 이미지를 만든다. 이미 있는 경로와 원본 별칭 경로는 거부한다.
- **한계 고지와 거부.** 모든 실행은 `SSD_WEAR_LEVELING_CAVEAT` 경고를 낸다. APFS는 `APFS_COW_UNSUPPORTED`로 정직하게 거부하며 1바이트도 쓰지 않는다.
- **파일시스템별 범위.** 공유·재사용 블록·클러스터는 항상 건너뛰고 `skipped`에 적는다. Ext3/Ext4는 비공유 데이터·매핑 블록, 일치 inode 슬롯, 디렉터리 활성·slack 항목(`metadata_csum` 꼬리 갱신), JBD2 사본(`csum_v2`/`csum_v3` 태그·descriptor CRC32C 재계산)을 정리한다. FAT12/16/32·exFAT은 비공유 클러스터와 디렉터리 항목(LFN 및 Stream+FileName 포함; 중간 자리는 `0xE5` 또는 `0x05`/`0x40`/`0x41`+`SetChecksum` 재계산)을 정리한다. NTFS는 비공유 non-resident 클러스터, resident `$DATA`/`$FILE_NAME` 및 runlist(USA 픽스업 재봉인), `$INDEX_ROOT`/`INDX`, `$UsnJrnl:$J` 기록(8바이트 정렬), `$LogFile` `RCRD` 클라이언트 데이터(`rec_type=0` + 픽스업 재봉인)를 정리한다. HFS+/HFSX는 비공유 데이터·리소스 포크 블록, Catalog/Extents Overflow 리프 레코드(오프셋 표 보존), 원형 저널 사본(`block_list_header`·`journal_header` 체크섬 재계산)을 정리한다. `--clear-journal`은 저널 영역 전체를 명시적으로 0으로 비운다.

### 6.17 가상 디스크 컨테이너와 이미지 복제 (신규)

`src/disk/container/`의 읽기 전용 컨테이너 해석기는 VHD(고정/동적), VHDX(고정/동적), QCOW/QCOW2(v1/v2/v3, zlib deflate), VMDK(`KDMV` monolithicSparse·streamOptimized·안전한 단일 평면 서술 파일), VDI(고정/동적), DMG(Apple UDIF `koly`/`blkx`/`mish`: raw·zero·zlib·LZFSE)를 `safety::reader::BlockReader` 위에서 선형 가상 블록 스트림으로 노출한다. 일반 파일에만 매직 바이트로 자동 판별하며(확장자 미의존), 암호화·backing file·로그 재실행 필요·미지원 압축 형식은 정직하게 거부한다. 구조는 `docs/ONDISK.ko.md`, 결정은 D123~D125에 있다.

- **`necrofs image create --source <S> [--partition N | --offset B [--length B]] --out <IMG> [--map <MAP>] [--resume] [--json]`.** 전체 디스크(`scope: "whole_disk"`), 단일 파티션(`scope: "partition"`), 또는 컨테이너 이미지를 읽기 전용으로 raw `.img`로 복사한다. 불량 섹터 재시도·0 채움·병합 `bad_ranges`, 원자적 체크포인트/이어받기, 스트리밍 SHA-256, 부가 메타데이터(`<OUT>.json`)를 기록하며 원본과 같은 저장소 출력은 거부한다(`UNSAFE_OUTPUT`, 종료 20).
- **`necrofs image write --source <IMG_OR_CONTAINER> --target <DEST> [--target-scope whole_disk|partition] [--allow-scope-mismatch] [--dry-run] [--allow-write] [--i-understand-this-erases] [--no-verify] [--json]`.** raw 또는 컨테이너 이미지를 마운트되지 않고 시스템 디스크·원본과 겹치지 않는 대상에 기록한다. 범위 불일치(`SCOPE_MISMATCH`)와 크기 초과는 종료 20으로 거부한다. 기본은 `--dry-run`이며 실제 기록은 `--allow-write`와 `--i-understand-this-erases` 둘 다 필수다. `--agent`에서는 무조건 거부(`HUMAN_REQUIRED`, 종료 22)한다. 기본으로 완료 뒤 다시 읽어 SHA-256을 검증한다(`--no-verify`로 생략).

### 6.18 살아 있는 파일·삭제 파일 통합 목록과 지정 파일 빠른 스캔(`--only`)

- **통합 수명 주기 모델(Ext2/3/4, FAT12/16/32·exFAT, HFS+/HFSX, APFS, NTFS 5계열 공통).**
  - `Event.kind`는 `"LIVE"`, `"DELETED"`, `"PREV_VERSION"` 세 값으로 통일한다.
  - 살아 있는 파일은 `engine: "live"`(`Engine::Live`), `free_block_ratio: 0.0`, `deleted_at: null`, `deleted_seq: null`, `name_status: "verified"`, `size_known: true`, `size_exact: true`를 사용한다. 정상 파일은 `status: "LIVE"`(`files/` 아래, `ok: true`), 손상된 살아 있는 파일은 `kind: "LIVE"`, `engine: "live"`를 유지한 채 `status: "PARTIAL"`(`files_partial/` 아래)로 내보낸다.
  - `LIVE` 파일이 소유한 할당 블록·클러스터는 재사용·손상이 아닌 정상 데이터로 읽는다.
  - 카탈로그 스키마는 버전 `16`이며 `kind TEXT` 열과 `PRIMARY KEY(kind, ino, generation)`(일반 SQLite `rowid` 테이블, `WITHOUT ROWID` 미사용)을 쓴다.
  - 필터는 `kind:live`, `kind:deleted`, `kind:prev`(별칭 `state:live`, `state:deleted`, `state:prev`), `engine:live`, `status:LIVE`를 지원한다.
  - CLI 텍스트 출력은 생존·삭제 개수를 나누어 보여 주고 각 행에 `[LIVE]`/`[DELETED]`/`[PREV_VERSION]` 표지를 붙이며, JSON 출력은 `live_files`, `deleted_files`, `previous_versions`, `candidates`와 행별 `kind`, `status`, `engine`을 포함한다.
  - TUI 파일 패널 제목은 `"Files:"` / `"파일:"`이며, `State` / `상태` 6칸(`ok`/`verif`/`part`/`unver`/`zeros`, `정상`/`검증됨`/`일부`/`미검증`/`0채움`) 앞에 `Kind` / `구분` 4칸(`LIVE`/`DEL`/`PREV`, `생존`/`삭제`/`이전`)을 두고, 넓은 화면 시각 열은 `LIVE`에 `mtime`, `DEL`/`PREV`에 `deleted_at`을 표시한다. 하단 줄·상태바·`F5` 창·`F4` 필터(`Kind`/`구분`, `ok`/`정상`)·`F6` 타임라인(`LIVE` 제외)에도 일관되게 반영한다.
- **지정 파일 빠른 스캔·직접 추출(`--only <경로_또는_패턴>`).**
  - `scan`, `filter`, `dump`, `plan`에서 `--only`를 여러 번 줄 수 있으며, TUI `F2`에 `"Find specific file (fast)"` / `"지정 파일 빠르게 찾기"` 항목을 둔다.
  - 정확한 경로(`/a/b.txt`, `a/b.txt`), 파일 이름(`b.txt`), glob 패턴(`*.docx`, `**/secret.*`)을 공용 `glob_match`와 Unicode NFC 정규화로 일치시켜 macOS NFD와 완성형 NFC 한글 이름을 모두 찾는다.
  - `--only`를 주면 `--catalog` 없이 메모리에서 바로 실행하며, `--full --only` 조합은 거부한다.
  - 전체 디스크 SHA-256(`source_hash`), `orphan_map`, `free_block_sweep`을 건너뛰고 일치하는 파일만 읽고 해시한다.
  - `scan_kind: "targeted"`, `only: [...]`, `not_examined: [...]`, `source_sha256: null`을 보고하고, 일치 결과가 없으면 이름 없는 카빙 데이터는 `--full`이 필요하다고 알리는 `TARGETED_NO_MATCH` 경고를 낸다.

### 6.19 안전한 GPT/MBR 파티션 편집기와 오프라인 크기 변경 (`necrofs part`·TUI)

- **하위 명령**: `part list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `repair`, `recover`, `backup`, `restore-backup`.
- **디스크 전용 기록**: 파티션 테이블 변경은 디스크·이미지 섹터에만 기록하고(`sync_all()`), OS 커널에는 알리지 않는다(`BLKPG`, `BLKRRPART`, `IOCTL_DISK_UPDATE_PROPERTIES` 미호출). CLI와 TUI 완료 안내 모두 커널 미통지를 명시하며 JSON에 `kernel_notified: false`를 남긴다.
- **오프라인 파일시스템+파티션 크기 변경(`part resize`·TUI `s`)**:
  - 지원 엔진(`src/part_resize/`): **FAT16/FAT32**, **exFAT**(앞쪽 빈 공간이 흩어져 있으면 옮긴 `NoFatChain` 파일을 FAT 연결 방식으로 변환), **Ext2/Ext3/Ext4**(데이터·디렉터리·htree·외부 xattr·간접 블록·extent 트리 분할·뒤쪽 그룹 inode 및 하드링크 재배치·전체 `metadata_csum` CRC32C 재계산), **NTFS**(데이터·경계 걸친 실행 목록·이름 있는 ADS·`$Bitmap` 재배치·USA 픽스업 재봉인·새 끝 섹터 백업 부트 섹터), **HFS+/HFSX**(Catalog·Extents Overflow B-tree의 데이터·리소스 포크 재배치·MSB Allocation File·`new_end - 1024` 백업 볼륨 헤더). **APFS**는 정직하게 거부한다(`APFS_RESIZE_UNSUPPORTED`, `diskutil apfs resizeContainer` 안내).
  - `--size`는 `BYTES`, `KiB`/`MiB`/`GiB`/`TiB`, `min`(섹터 정렬 최소 사용 크기), `max`(뒤쪽 연속 빈 공간, 파일시스템 테이블 상한 적용)를 받는다.
  - 안전한 쓰기 순서: **확장**은 `.nfpart` 백업 → GPT/MBR 끝 LBA 확장 → `sync_all()` → 파일시스템 확장 → `sync_all()`. **축소**는 `.nfpart` 백업 → 뒤쪽 블록·클러스터·inode 재배치 및 파일시스템 축소 → `sync_all()` → GPT/MBR 끝 LBA 축소 → `sync_all()`.
  - `--out-image <NEW_FILE>`은 `--source`를 엄격히 `O_RDONLY`로 유지하고, 임시 사본을 만든 뒤 사본만 크기 변경·`sync_all()`·`persist_noclobber`로 게시한다.
  - 0바이트 정직한 거부(종료 20): `READONLY_CONTAINER`, `DIRTY_FILESYSTEM`, `INSUFFICIENT_SPACE`, `OVERLAPPING_PARTITION`, `APFS_RESIZE_UNSUPPORTED`, `ENCRYPTED_FILESYSTEM`, `UNSUPPORTED_RESIZE`, `UNSUPPORTED_FEATURE`, `FAT_TABLE_LIMIT`, `FAT_TYPE_BOUNDARY`, `EXT_GDT_LIMIT`, `EXT_JOURNAL_IN_TAIL`, `EXT_METADATA_IN_TAIL`, `NTFS_FIXED_METADATA_IN_TAIL`, `HFS_METADATA_IN_TAIL`.
- **안전장치**:
  - 읽기 전용 가상 디스크 컨테이너(`.vhd`·`.vhdx`·`.qcow`·`.qcow2`·`.vmdk`·`.vdi`·`.dmg`)는 `READONLY_CONTAINER`(종료 20)로 정직하게 거부한다.
  - 변경 명령은 기본적으로 `--dry-run`(0바이트 기록)이며, 실제 원본 기록은 `--allow-write`와 `--i-understand-this-erases <정확한_원본_경로>` 둘 다 필요하다.
  - `--agent` 모드는 모든 원본 쓰기를 무조건 거부한다(`HUMAN_REQUIRED`, 종료 22). `part list`와 `--dry-run`은 허용한다.
  - 실행 중인 OS의 시스템·부팅 디스크는 `SYSTEM_DISK`(종료 22)로 거부한다. `init`·`repair`·`recover`·`restore-backup`은 디스크의 어느 파티션이라도 마운트돼 있으면 거부하고, `delete`·`edit`·`grow`·`resize`는 대상 파티션이 마운트돼 있으면 거부한다(`LIVE_SOURCE`, 종료 22).
- **쓰기 전 자동 백업과 롤백**: `--no-backup`을 주지 않으면 기록 전 LBA `0..34`와 끝 34섹터를 덮어쓰지 않는 `.nfpart` 파일(SHA-256 검증)에 저장한다. `part restore-backup`은 매직·헤더·SHA-256·디스크 크기 일치를 검증한 뒤 복원한다.
- **TUI 대화형 파티션 편집기**: 대상 고르기 화면에서 `p`(또는 `파일 -> 파티션 편집`)로 연다. 메모리 대기 모드로 변경 배지(`↔ 크기변경` 포함)를 미리 보여 주며(`i`/`a`/`d`/`e`/`g`/`s`/`r`/`u`/`U`/`w`/`Esc`), `w` 시 대상 파일 이름 직접 입력 확인, 자동 백업, 커널 미통지 안내, 즉시 `app.disk` 다시 읽기를 수행한다.

### 6.20 무결성 검사기와 선택적 안전 오프라인 복구 (`necrofs check`)

- 순수 Rust·OS 중립 검사기(`src/check/`: `part`, `ext`, `fat`, `ntfs`, `hfs`, `apfs`)가 GPT/MBR 파티션 테이블과 Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, 비암호화 APFS를 검사한다.
- 기본 동작은 가상·포렌식 컨테이너(`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`, `.E01`, `.aff4`)를 포함해 엄격히 읽기 전용(`O_RDONLY`, 0바이트 기록)이다.
- `--repair`는 기본 `--dry-run`(0바이트 기록)이다. 원본 직접 복구는 `--allow-write`와 `--i-understand-this-erases <정확한_원본>` 둘 다 필요하며(`--out-image <NEW_FILE>`로 원본 `O_RDONLY` 유지 가능), 커널 통지 없이 디스크 섹터에만 기록한다. 마운트·시스템 디스크와 `--agent` 쓰기(`HUMAN_REQUIRED`, 종료 22), 컨테이너 복구(`READONLY_CONTAINER`, 종료 20)를 거부한다.
- 선택적 안전 복구: 예비 헤더·슈퍼블록·부트·GPT 복원, FAT1→FAT2 동기화, 체크섬·FSInfo 재계산, 정상 고아 비트맵 회수. 위험한 손상(교차 연결 블록, 더러운 저널·NTFS `$LogFile`, 손상 B-tree, `APFS_REPAIR_UNSUPPORTED` APFS)은 정직하게 거부하며 읽기 전용 `dump` 후 OS 기본 `fsck`/`chkdsk`/`diskutil`을 안내한다.

### 6.21 마운트 없는 파일시스템 쓰기 (`necrofs fs`와 TUI `P`)

- 하위 명령: `fs put`, `fs mkdir`, `fs rm`(`src/fs_write/`: `fat`, `exfat`, `ext`) 및 TUI `Place::Files` **`P`** 호스트 파일 복사.
- 지원 대상: **FAT16**, **FAT32**, **exFAT**, **Ext2/Ext3/Ext4** raw 디스크 및 raw `.img` 파일.
- 정직한 거부(종료 20, 0바이트 기록): NTFS·HFS+/HFSX·APFS·FAT12(`FS_WRITE_UNSUPPORTED`), 더러운 파일시스템(`DIRTY_FILESYSTEM`), 공간 부족(`INSUFFICIENT_SPACE`), 가상·포렌식 컨테이너(`READONLY_CONTAINER`).
- 안전 관문: 기본 `--dry-run`, 원본 쓰기는 `--allow-write`와 `--i-understand-this-erases <정확한_원본>` 둘 다 필수(`--out-image <NEW_FILE>`로 원본 `O_RDONLY` 유지), 마운트·시스템 디스크와 `--agent` 쓰기 거부(`HUMAN_REQUIRED`, 종료 22), 커널 미통지 디스크 전용 기록(`sync_all()`).

### 6.22 프로 포렌식, 이상 징후 탐지, bodyfile, 스트리밍 압축

- 단일 순회 해시·프로파일링(`src/forensics/`): 추가 읽기 없이 `scan`·`filter`·`dump`에서 `SHA-256`·`SHA-1`·`MD5`, 섀넌 엔트로피(`0.0~8.0`), 매직 바이트 MIME 형식을 계산한다.
- 선택자: `--hashset <FILE>`(`HASHSET_MATCH`), `--exclude-hashset <FILE>`(정상 화이트리스트), 스트리밍 `--grep <PATTERN>`(`--grep-ignore-case`), `mime:` glob, `flag:` 필터, MACB·`atime` 조건(`created>=`/`<`, `mtime>=`/`<`, `ctime>=`/`<`, `atime>=`/`<`).
- 이상 징후 플래그: `TIMESTOMP_SUSPECT`(NTFS `$STANDARD_INFORMATION`이 `$FILE_NAME`보다 60초 초과 과거), `HIGH_ENTROPY_MISMATCH`(1024 B 이상·엔트로피 7.8 이상인 일반 텍스트/비압축 확장자), `EXT_MIME_MISMATCH`(매직 바이트와 확장자 불일치).
- 타임라인: `timeline --format text|json|csv|bodyfile`(Sleuth Kit 11필드 `mactime` bodyfile; CSV에 `atime`·`mtime`·`ctime`·`crtime` 포함).
- 스트리밍 아카이브·이미징: `dump --archive <FILE>`로 `.tar.zst`/`.tar.gz`/`.tar`에 복구 파일·`manifest.json`·`recovery.log`·`SHA256SUMS`를 직접 묶는다. `image create --compress none|zst|gzip [--split BYTES]`는 `raw_sha256`·`compressed_sha256`·조각별 해시를 기록하며 `image write`는 압축·분할 부가 파일을 거부한다. 번들 `zstd =0.14.3`/`zstd-sys =2.1.2`로 배포 대상 5종 모두 `BSD-3-Clause`를 유지한다.

### 6.23 포렌식 디스크 컨테이너: E01과 AFF4

- **E01 / EWF v1**(`src/disk/container/e01.rs`): 단일·다중 분할 읽기 전용 해석(`.E01`, `.E02`~`.E99`, `.EAA`…, 심볼릭 링크·경로 이탈 거부, 순번·지오메트리·GUID 검증, 보조 섹션 `EWF_SECTION_SKIPPED` 경고), EWF v2(`.Ex01`) 거부(`EWF_V2_UNSUPPORTED`). `image create --format e01`은 deflate 압축 EWF v1, 선택 `--case-number`/`--evidence-number`/`--examiner`/`--description`, MD5·SHA-1·SHA-256 부가 정보, 통합 `--split <BYTES>`(`alias = "segment-size"`) 분할을 지원한다.
- **AFF4 v1.0 ZIP64**(`src/disk/container/aff4.rs`, `forensic_codecs.rs`): `information.turtle` 엄격 판별(일반 ZIP 무시), `aff4:ImageStream` bevy와 `aff4:Map` 희소·0 매핑, 순수 Rust `stored`/`deflate`/`snappy`/`lz4` 코덱, 암호화 거부(`AFF4_ENCRYPTED`). `image create --format aff4`는 `--compression stored|deflate|snappy|lz4`(raw `--compress none|zst|gzip`과 구분)를 쓰며 AFF4에서 `--split`/`--segment-size`는 거부한다.
- 두 형식 모두 `devices --source`·`inspect`에서 `container_info`를 노출하며 쓰기 명령은 `READONLY_CONTAINER`(종료 20)로 거부한다.

### 6.24 Linux XFS (v4·v5 CRC32C, 읽기 전용)

- 모듈: `src/fs_xfs/`(`superblock`, `ag`, `inode`, `dir`, `journal`, `volume`, `app`, `layout`) 및 `src/check/xfs.rs`.
- XFS v4·v5(`fs_ext::kernel_crc32c` 재사용 BE CRC32C 검증), 할당 그룹 헤더(`XAGF`/`XAGI`), 단형 B+tree(`ABTB`/`ABTC`/`IABT`/`FIBT`), v2/v3 inode, local/extent/BMAP 포크, v2/v3 디렉터리, xattr, 순환 로그(`0xFEEDBABA`)를 해석한다.
- `devices --source`, `inspect --live-tree`, `journal`, `timeline`, `scan`/`filter`/`dump`(지정 `--only` 포함), TUI, 읽기 전용 `necrofs check`를 지원하며 `--repair`는 거부한다(`XFS_REPAIR_UNSUPPORTED`).

### 6.25 Btrfs (단일 장치, 읽기 전용)

- 모듈: `src/fs_btrfs/`(`superblock`, `chunk`, `btree`, `volume`, `app`, `layout`) 및 `src/check/btrfs.rs`.
- 슈퍼블록 사본(64 KiB, 64 MiB, 256 GiB), CoW B-tree, 청크·스트라이프 매핑, 서브볼륨·스냅샷, 고아 리프 스캔, 인라인/zlib/LZO/zstd extent를 읽는다.
- 예비 슈퍼블록(`BTRFS_BACKUP_SUPERBLOCK`), 미검증 체크섬(`BTRFS_CSUM_UNSUPPORTED`), 누락 장치(`BTRFS_MISSING_DEVICE`), RAID5/6/10(`BTRFS_RAID_UNSUPPORTED`), 고아 스캔 상한(`BTRFS_ORPHAN_SCAN_LIMIT`)을 정직하게 경고하며 `--repair`는 거부한다(`BTRFS_REPAIR_UNSUPPORTED`).

### 6.26 F2FS (읽기 전용)

- 모듈: `src/fs_f2fs/`(`superblock`, `checkpoint`, `nat_sit`, `node`, `volume`, `app`, `layout`) 및 `src/check/f2fs.rs`.
- 주·예비 슈퍼블록, 이중 체크포인트(`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT 비트맵, 노드/인라인/직접/간접 배치, 고아 노드 스캔을 지정 `--only`와 TUI까지 통합한다.
- 더러운 체크포인트(`F2FS_VOLUME_DIRTY`), 오류·점검 플래그(`F2FS_CP_ERROR_FLAG`, `F2FS_CP_FSCK_NEEDED`), `fscrypt` 파일(`F2FS_ENCRYPTED`), 스캔 상한(`F2FS_ORPHAN_SCAN_LIMIT`, `F2FS_WALK_LIMIT`)을 경고하며 `--repair`는 거부한다(`F2FS_REPAIR_UNSUPPORTED`).

### 6.27 공개 Rust 라이브러리 크레이트와 Cargo 피처 (`src/lib.rs`, `src/api.rs`)

- `necrofs`를 라이브러리 크레이트(`src/lib.rs`)와 얇은 실행 파일 진입점(`src/main.rs` → `necrofs::run_cli()`)으로 분리했다.
- Cargo 피처: `default = ["cli", "tui", "update"]`, `cli = ["dep:clap"]`, `tui = ["cli", "dep:crossterm", "dep:unicode-width"]`, `update = ["dep:ureq"]`, `[[bin]] name = "necrofs" required-features = ["cli"]`.
- `clap`·TUI 내부 타입을 노출하지 않고 `Error`, `Result<T>`, `BadRange`, `BlockReader`와 파사드 모듈 `disk`, `scan`, `extract`, `check`, `forensics`, `smart`, `part`, `part_resize`, `image`를 제공한다.

### 6.28 읽기 전용 S.M.A.R.T. 상태 점검·하드웨어 식별 (`necrofs smart`, `devices --smart`)

- 모듈: `src/smart/`(`nvme`, `ata`, `health`, `platform`, `mod`). 외부 도구(`smartctl`)를 호출하지 않는다.
- NVMe Identify Controller/Namespace·Log Page `0x02`와 ATA IDENTIFY DEVICE·SMART Data+Thresholds(Linux SAT-4 패스스루, Windows 읽기 전용 OS 질의, macOS 정직한 폴백)를 해석한다.
- 철저히 읽기 전용(0바이트 기록)이며 `--agent`에서 허용된다. 고장 징후는 `CRITICAL_IMAGING_RECOMMENDED`, 일반 파일은 `NOT_A_PHYSICAL_DISK`, 기타 제한은 `PERMISSION_DENIED`·`SMART_UNSUPPORTED_BY_BRIDGE`·`SMART_CHECKSUM_BAD`로 보고한다.

### 6.29 스마트 사용 블록 이미징·직접 디스크 복제 (`image create --used-only`, `necrofs clone`)

- `image create --used-only`는 정상 Ext2/3/4·FAT12/16/32·exFAT·NTFS·HFS+/HFSX 볼륨의 미할당 빈 공간을 건너뛰며 신뢰 가능한 비트맵이 없으면 `BITMAP_UNAVAILABLE_FULL_COPY`와 함께 전체 복사한다.
- `necrofs clone`(`src/clone.rs`)은 디스크·파티션·raw·컨테이너 원본을 마운트되지 않은 raw 대상으로 직접 복제하며 `--smart`, 예비 GPT 재배치, `--auto-expand`, 스테이징 기반 안전 `--auto-shrink`(원본 미수정), `--new-uuids`, 기본 재읽기 검증(`--no-verify`로 생략)을 지원한다.
- 기본 `--dry-run`, 원본 쓰기는 `--allow-write` + `--i-understand-this-erases <정확한_대상>` 필수, 마운트·시스템·원본 중첩·공간 부족·컨테이너 대상 거부, `--agent` 무조건 거부(`HUMAN_REQUIRED`, 종료 22), 커널 미통지 디스크 전용 기록을 강제한다.

### 6.30 두 이미지 포렌식 비교·랜섬웨어 탐지 (`necrofs diff`, `necrofs::diff`)

- 8개 파일시스템 계열의 두 디스크·파티션·지원 컨테이너를 읽기 전용으로 비교한다(`--agent` 허용).
- `created`, `deleted`, `modified`, `renamed`(비어 있지 않은 동일 SHA-256 1:1 매칭), `ransomware_suspect`(엔트로피 `>= 1.5` 상승해 `>= 7.8` 도달 또는 접두사 일치 고엔트로피 교체)를 보고하며 `--blocks`(`--block-size`, 기본 4096)로 병합된 변경 바이트 구간(`changed_ranges`)을 낸다.

### 6.31 순수 Rust 암호화 해제·볼륨 관리자 (`src/disk/volmgr/`)

- `UnlockOptions`와 `--member`로 읽기 전용 LUKS1/2(PBKDF2·Argon2i/Argon2id·AF 분할·AES-XTS-plain64), BitLocker(48자리 복구 암호·AES-128/256-XTS), LVM2(linear/striped), mdadm v1.2(RAID0, 저하 모드 포함 RAID1, 1개 누락 XOR 복원 RAID5)를 지원한다.
- 비밀값은 출력하지 않으며 키 누락/오입력, 구형 AES-CBC/Elephant, 복구 보호기 없는 TPM 전용 볼륨은 `UNLOCK_FAILED`(종료 20)로 정직하게 거부한다. 원본 쓰기 명령은 해제/스택 볼륨을 `READONLY_CONTAINER`로 거부한다.

### 6.32 원격 HTTP 범위 읽기·표준 출력 스트리밍 이미징·OS 아티팩트

- `src/disk/remote.rs`: 선택 `ureq`(`feature = "update"`)를 재사용하는 읽기 전용 HTTP/HTTPS 바이트 범위 `BlockReader`(`HEAD` 탐색 및 1바이트 `Range` 폴백, 최대 16 MiB RAM 64 KiB LRU 캐시, 최대 1 MiB 병합 요청). 변경 명령은 원격 URL을 `REMOTE_SOURCE_READONLY`(종료 22)로 거부한다.
- `image create --out - [--compress none|zst|gzip] [--meta PATH] [--used-only]`는 임시 파일 없이 표준 출력으로 이미지 바이트를 직접 스트리밍한다(표준 출력이 이미지이므로 `--json`/`--agent` 거부).
- `src/artifacts/`(`necrofs artifacts`, `necrofs::artifacts`): SQLite 삭제 행(`FREELIST`/`UNALLOCATED_CELL`/`WAL_FRAME`), Windows `.lnk`, Prefetch `.pf`(SCCA/MAM), `.evtx`, 레지스트리 `regf` 하이브, NTFS `Zone.Identifier` ADS, macOS `com.apple.quarantine` 확장 속성을 읽기 전용으로 추출한다.

### 6.33 마운트 없는 NTFS·HFS+/HFSX 쓰기 (`src/fs_write/{ntfs,hfs}.rs`)

- 기존 드라이런/`--out-image`/이중 플래그 안전 관문 아래 NTFS(`/usr/bin/ntfsfix -n` 종료 0 검증)와 HFS+/HFSX raw 디스크·이미지에 `fs put`, `fs mkdir`, `fs rm`, TUI `P`를 확장한다.
- APFS·FAT12는 `FS_WRITE_UNSUPPORTED`, 더러운 볼륨은 `DIRTY_FILESYSTEM`, BitLocker는 `BITLOCKER_ENCRYPTED`로 거부한다.

### 6.34 TUI 기능 확장 (`src/tui/tools.rs`)

- `h`(S.M.A.R.T. 상태), `k`/`R`(검사·안전 복구 대화상자), `g`(이미징·복제 마법사), `i`(엔트로피·MIME·플래그·SHA-1/MD5 포렌식 열), `F4` 이상 플래그·MACB 필터와 새 한국어 번역 135건을 추가한다.

### 6.35 C ABI 라이브러리·Python 바인딩 (`ffi/`, `python/`)

- 워크스페이스 멤버 `ffi/`(`necrofs-ffi`)가 `necrofs`(`default-features = false`) 위 읽기 전용 JSON 입출력 C 함수(`cdylib`/`staticlib`/`rlib`)를 `catch_unwind`, 스레드별 `necrofs_last_error()`, 알 수 없는 키 거부, 수기 작성 `ffi/include/necrofs.h`와 함께 제공한다.
- `python/necrofs/`는 표준 `ctypes`로 공유 라이브러리를 감싼다(`extract` 기본값 `verify=True`).

### 6.36 파서 퍼징 견고화 (`src/fuzzing.rs`, `tests/fuzz_all.rs`)

- 외부 크레이트 없는 결정적 변형 퍼징 하니스로 43개 대상(파일시스템·파티션 표·컨테이너·디코더)과 회귀 시험 7건을 추가해 AFF4 Turtle UTF-8 이스케이프 패닉, HFS+/FAT 과대 사전 할당, LZFSE `n_matches` 정지, 비현실적 파일 크기 정지/오버플로(`IMPLAUSIBLE_FILE_SIZE`)를 수정한다.
