# 복구 엔진

scan과 dump는 먼저 A와 B를 실행한다. A는 저널에서 같은 세대의 inode가 가리킨 블록을 찾고, B는 해당 파일이 존재한 시기의 디렉터리 기록에서 이름을 찾는다. timeline은 이 저널 기록을 보여 준다.

C는 주인을 잃은 ext4 블록 목록과 ext3 간접 블록을 읽는다. 결과에 매핑 블록 번호, 파일 안에서의 시작 위치, 확인한 저널 순번을 기록한다. 파일 중간의 리프는 조각으로 제공한다. ext3에서는 직접 블록 12개의 위치를 추정하며, 그곳에 식별 가능한 파일 시작부가 있어야 후보로 채택한다. `orphan_map.assumed_prefix_blocks`는 위치를 추정한 앞부분의 블록 수다. 간접 포인터가 하나뿐이면 NPY·MAT·HDF5 구조에서 읽은 파일 끝이 13번째 블록 안에 있고 13개 블록 모두 미할당이며 다른 후보가 사용하지 않을 때만 채택한다.

D는 저널 재생을 반영한 비트맵에서 앞선 엔진이 쓰지 않은 빈 블록을 검사한다. NPY, MAT v5, MATLAB 7.3, HDF5와 코드 파일을 찾는다. 텍스트는 인접 블록, UTF-8 문자와 끝의 0 채움을 이용해 경계를 추정한다. MAT 변수명이 확인되면 결과에 함께 기록한다.

C와 D의 결과에는 낮은 확신도 표시 `LOW_CONFIDENCE`가 붙으며 `files_partial/recovered/`에 저장된다. `CONTIG_ASSUMED`는 블록의 연속 배치를 가정했다는 뜻이다. `HIGH_STRUCTURAL`은 파일 구조와 할당 정보의 일치도를 나타낸다. 모든 추정 결과는 `ok: false`이며, 삭제 전 해시가 있으면 대조할 수 있다.

E는 미할당 블록에서 Git 개별 객체의 압축을 풀어 내용과 객체 식별값을 기록한다. Vim 임시 파일은 첫 블록을 조각으로 보존한다. 내용 해시가 같은 사본은 `duplicate_group`에서 함께 찾을 수 있다.

`name_hypotheses`에 이름 후보, 근거 순위·가중치·출처가 나온다. 저널 이름, 디렉터리의 삭제 흔적, 파이썬 캐시, MATLAB 자동 저장본, 셸 기록, 코드에서 참조한 파일명과 내부 선언을 대조한다. 근거가 동률이면 블록 이름을 유지한다. SQLite의 `io_edges`에는 참조한 파일, 수행한 연산, 참조 대상 이름이 들어간다. 살아 있는 단서 파일은 크기가 64 KiB 이하인 것만 읽는다. 복구된 스크립트는 앞의 64 KiB까지, 미할당 바이트코드 흔적은 첫 블록을 조사한다. Git 개별 객체는 연속한 미할당 블록에 있어야 하며 압축 전후 각각 최대 16 MiB다. 이름 추정은 복구 성공 판정을 올리지 않는다.

살아 있는 SHA256SUMS 또는 .sha256 파일에서 GNU 형식의 해시와 파일명을 읽는다. 해시가 맞으면 원래 이름의 단서로 기록하며 복구 상태는 그대로 둔다.

디렉터리 항목이 합쳐진 자리에서는 기록 길이와 정렬 경계를 따라 예전 항목을 읽는다. 저널에서 이름을 특정 세대에 연결하려면 완료된 같은 기록에서 사용 중인 디렉터리 항목과 파일 번호를 함께 확인해야 한다. 빈 공간에 남은 이름은 이전 세대의 것일 수 있다. 디렉터리 색인(htree)의 내부에는 이름 해시와 블록 번호가 있으므로 이름은 실제 디렉터리 항목에서 읽는다.

내용으로 찾은 파일에도 삭제된 파일 번호가 남아 있을 수 있다. 할당이 풀린 번호에서 삭제 시각, 연결 수 0, 파일 크기, 하나로 이어진 데이터 구간을 확인하고 복구된 바이트의 위치·길이와 대조한다. 남은 이름이 본문의 이름 선언, 해시 목록 또는 내용이 같은 자동 저장본과 일치해야 이름을 붙인다. 이름 단서가 충돌하면 임시 경로를 유지한다. 통째로 지운 디렉터리는 그 번호가 첫 블록을 여전히 가리켜야 하며, 자식 파일의 변경·삭제 시각이 폴더 삭제 시각보다 늦으면 제외한다. 현재 디렉터리는 같은 블록에 접두사·숫자 자릿수·확장자가 맞는 이웃 파일 두 개가 있을 때 잔여 이름을 사용한다. 번호가 빠졌다는 이유로 이름을 만들어 붙이지 않는다. 이 추가 탐색은 항목·블록 검사 8,192회, 삭제 디렉터리당 256블록까지다. 소스 첫머리의 `# File: reduce.py`, `% @file reduce.m`, `# Module: lab.reduce`도 추정 근거다. 셔뱅 한 줄만으로는 실행기를 알 수 있다. 오래된 헤더가 남으면 추정 이름이 틀릴 수 있다.

FAT와 exFAT에는 이런 흔적이 없다. 유일한 엔진 `directory`는 삭제 뒤에도 남는 디렉터리 항목에서 이름, 크기, 시각, 첫 클러스터를 읽는다. 항목에 모든 클러스터가 적혀 있으면(클러스터 하나, 또는 exFAT NoFatChain) `confidence`가 RECORDED_RUN, 나머지를 가정했으면(`CONTIG_ASSUMED`, exFAT에서는 `FAT_CHAIN_UNCONFIRMED`도) HEURISTIC이다. 이런 파일은 VERIFIED가 되지 않는다. `reused_by`는 그 파일에 필요한 클러스터를 지금 가진 살아 있는 파일이며, 그 구간은 손상이다. `details`는 파일마다 찾은 방법을 적는다.

HFS+와 HFSX는 `engine:journal`로 원형 저널 전체를 훑는다. TN1150 검사합이 맞는 삭제 전 목록·조각 기록은 전체 조각이 남았을 때 `EXACT_EXTENT`가 되며, 덮였거나 손상된 저널은 `JOURNAL_WRAPPED`·`JOURNAL_DAMAGED`로 알린다. APFS는 세 단계를 쓴다: `snapshot`(`SNAPSHOT`, 가장 높음), `checkpoint`(`CHECKPOINT`, 높음), `orphan`(`MAPPED_ORPHAN`, 중간, 절대 VERIFIED 아님). 암호화된 APFS는 `ENCRYPTED_APFS`로 멈춘다.

NTFS는 `mft` 엔진으로 지워진 MFT 기록(`IN_USE` 해제, USA 픽스업 검증), `$Bitmap`, `$Extend\$UsnJrnl:$J`(V2/V3, 앞쪽 sparse 생략), `$LogFile` 머리글을 읽는다. 내용이 온전한 MFT 기록 안에 바로 있으면 `MFT_RESIDENT`, non-resident 구간이 `$UsnJrnl:$J`나 `$LogFile` 기록으로 뒷받침되면 `RECORDED_RUN`, 미보강이면 `HEURISTIC`(`UNCORROBORATED_RUN`·`LOW_CONFIDENCE`)이다. 재사용 클러스터는 0으로 채우고 `PARTIAL`·`reused_by`로 알린다. Microsoft가 공개하지 않은 `$LogFile` 전체 재실행은 시도하지 않으며 Ext 방식 `VERIFIED`는 붙이지 않는다. BitLocker와 EFS 암호화 데이터는 짐작하지 않고 정직하게 알린다.

OpenZFS(`src/fs_zfs/`)는 단일 장치 및 단일 미러 구성원 풀을 읽기 전용으로 열어 vdev 레이블 L0~L3, XDR `nvlist`, uberblock 링(`0x00BAB10C`), MOS, DSL 루트 디렉터리, 스냅샷, ZPL(`dnode_phys_t`, MicroZAP/FatZAP, SA/znode MACB 시각, LZ4·gzip·zstd 압축 해제)을 읽는다. 삭제·이전 파일은 스냅샷(`engine:snapshot`, `SNAPSHOT`)과 이전 유효 uberblock TXG(`engine:checkpoint`, `CHECKPOINT`)에서 복구하며, 암호화 데이터셋(`ZFS_ENCRYPTED`), 불완전 다중 vdev·RAID-Z(`ZFS_MISSING_VDEV`), 오프라인 복구(`ZFS_REPAIR_UNSUPPORTED`)는 정직하게 알린다.

ISO 9660 + Joliet + Rock Ridge(`src/fs_iso/iso9660.rs`), ECMA-167 / OSTA UDF 2.60(`src/fs_iso/udf.rs`), SquashFS v4.0(`src/fs_squashfs/`)은 살아 있는 파일만 담은 읽기 전용 파일시스템이다(`engine:live`, `NO_JOURNAL`, 오프라인 복구는 `READONLY_FS_REPAIR_UNSUPPORTED`로 거부).
