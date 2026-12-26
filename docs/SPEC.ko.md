# necrofs v0.2 — SPEC

## 4. v0.1 명세 정오표

아래 표의 수정이 v0.1 본문보다 우선한다. "검증" 열은 근거를 뜻한다: 실험 = 이번에 실제 이미지로 확인, 문서 = 커널 문서와 대조, 기억 = 대조하지 못했으므로 astra가 픽스처로 확인해야 함.

### 4.1 안전성 (원본 훼손 위험)

| v0.1 위치 | 문제 | 수정 | 검증 |
| --- | --- | --- | --- |
| 4.1 `dev_id = st_dev` | 블록 디바이스 노드의 `st_dev`는 devtmpfs 값이라 동일 볼륨 차단이 절대 걸리지 않는다 | 블록 디바이스는 `st_rdev`를 쓰고, 타겟의 `st_dev`와 비교한다 | 기억 |
| 4.2 S\_IFREG 처리 | 이미지 파일을 주면 그 파일이 놓인 디스크를 스캔한다 | `SourceKind::ImageFile` 추가. 일반 파일이고 오프셋 0x438에 0xEF53이 있으면 이미지로 취급한다 | 설계 |
| 3.2 `--catalog` 기본값 | `./necrofs_catalog.sqlite`와 WAL, 로그가 소스 볼륨에 쓰일 수 있다 | 카탈로그, 로그, 플러그인 작업 디렉토리 전부에 타겟과 같은 가드를 적용한다. 위반 시 종료 코드 20 | 설계 |
| 4.2 rw 마운트 | 경고만 하고 진행한다 | 읽기 전용 마운트도 저널 재생이 가능하므로 마운트된 원본은 종료 코드 22로 거부 | 설계 |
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
- 소스 종류는 `BlockDevice`, `ImageFile`, 그리고 Linux에서 예외로 받는 `MountedPath`다. 권장 순서는 이미지 파일, 언마운트된 장치 순이다.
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

대형 디스크 스캔은 블록 그룹 단위 체크포인트를 `scan_progress` 테이블에 남겨 중단 후 재개할 수 있게 한다.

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
