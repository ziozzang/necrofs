# 디스크 구조 근거표

necrofs가 읽거나 쓰는 모든 파일시스템, 컨테이너, 파티션 테이블의 공개 규격 및 고정 이미지 확인 오프셋 목록이다. [English](ONDISK.md)

- [Ext2/3/4·JBD2](#2단계-확인-근거) · [XFS (v4·v5 CRC32C)](#xfs-v4-및-v5-crc32c) · [Btrfs](#btrfs) · [F2FS](#f2fs-flash-friendly-file-system-srcfs_f2fs) · [파티션 표·표지](#파티션-표와-컨테이너-표지) · [FAT12/16/32·exFAT](#fat12-fat16-fat32-exfat) · [HFS+·HFSX](#hfs와-hfsx-apple-tn1150) · [APFS](#apfs-apple-file-system-reference) · [NTFS](#ntfs) · [가상·포렌식 컨테이너(E01·AFF4 포함)](#가상-디스크-컨테이너) · [파티션 편집(`.nfpart`)](#파티션-테이블-편집-srcpart) · [볼륨 관리자·암호화(`src/disk/volmgr/`)](#볼륨-관리자와-암호화-srcdiskvolmgr)

ext는 리틀엔디언이며 슈퍼블록 기준점은 이미지의 1024바이트다. JBD2는 빅엔디언이다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| ext 기하 정보 | 블록 수 하위 0x04, 첫 블록 0x14, 블록 크기 지수 0x18, 그룹당 블록 0x20(각 u32), 매직 0x38/u16 | 커널 슈퍼블록 표 |
| ext 배치 | 개정 0x4c/u32, inode 크기 0x58/u16, 기능 0x5c/60/64(u32), 디스크립터 크기 0xfe/u16, 블록 수 상위 0x150/u32 | 커널 문서, §4.2의 크기 실험 |
| 저널 위치 | UUID 0xd0/16바이트, inode 0xe0/u32, 장치 0xe4/u32, 백업 0x10c/17 u32 | 커널 표, 백업은 inode 8과 대조 필요 |
| 그룹 | 비트맵·inode 비트맵·테이블 0/4/8(u32), 플래그 0x12/u16, 상위 0x20/24/28(u32) | 커널 그룹 표 |
| inode·extent | SPEC 4.2·6.2의 오프셋·플래그·인덱스·리프·generation | 삭제 inode 실험. 깊은 트리는 S7에서 확인 |
| 저널 | SPEC 6.2의 슈퍼블록·태그·플래그·커밋·리보크 표 | 커널 문서. 체크섬 계산은 3단계에서 확인 |
| MAT·HDF5 | SPEC 4.4의 엔디언·유저블록·EOF | MAT 실험, HDF5 EOF 미검증 |

[슈퍼블록](https://docs.kernel.org/filesystems/ext4/super.html) · [그룹](https://docs.kernel.org/filesystems/ext4/group_descr.html) · [저널](https://docs.kernel.org/filesystems/ext4/journal.html)

8개 이미지에서 기하 정보를 확인했다. 매직 절대 위치 0x438, 64BIT가 있을 때 디스크립터 크기는 0x4fe의 u16이다. 값은 PROGRESS의 변형별 표에 있다.

## 2단계 확인 근거

삭제 전 트리의 inode 번호·크기·generation·atime/ctime/mtime 초를 debugfs stat과, 할당 여부를 testb와, 논리·물리 배치를 보관 정답과 대조했다. F2는 inode 128바이트와 1 KiB 블록의 2번 블록에 있는 그룹 테이블을 시험한다. F3/F4의 디스크립터는 32바이트다. 추가 시험에서 외부 extent 리프(ETB0)와 이중 간접 블록(DIND)을 확인했다. 확장 시각의 시대 비트와 64 KiB 디렉터리 레코드는 별도 자료에서 검증해야 한다.

삭제 후 각 이미지에서 debugfs bmap <8> 0으로 저널 슈퍼블록을 찾아 +0x28의 빅엔디언 기능값을 읽었다. +0x1c의 시작 블록은 모두 0이었다. ext 슈퍼블록 +0x10c의 앞 60바이트는 debugfs imap <8>로 찾은 inode 8 +0x28의 i_block 60바이트와 일치했다. 백업 끝 두 워드와 태그 체크섬 공식은 이번 대조 범위 밖이다.

| 변형 | 저널 첫 물리 블록 | JBD2 incompat |
|---|---:|---:|
| F1 | 15 | 0x12 |
| F2 | 16385 | 0x12 |
| F3 | 11 | 0x00 |
| F4 | 1037 | 0x01 |

원문 실험에서는 기본 ext4가 0x13이었다. 이번 자료도 16바이트 V3 태그 형식을 포함한다.

3단계에서 F1 V3 사본 18개와 F2 사본 22개의 CRC가 전부 일치했다. F1의 물리 블록 16에서 +0x0c는 원래 블록 25, +0x18은 태그 CRC 0x13d0d5af, +0x1c는 0으로 채운 UUID 16바이트였다. F3·F4는 태그 체크섬 없는 사본 각 16개다. 합성 링은 기존 태그 폭 2종, V2 패딩 폭 2종, V3, 이스케이프, 끝 접힘을 검증한다.

4단계 비정상 종료 이미지의 JBD2 +0x1c 시작 위치는 0이 아니다. 시작 위치/시퀀스는 F1 14/6, F2 17/6, F3 14/6, F4 12/5였고 각각 커밋된 원래 위치 7개를 메모리에 덮었다. F1의 홈 비트맵 두 개와 그룹 디스크립터를 삭제 전 상태로 돌린 임시 사본에서 debugfs는 복구 대상 블록을 사용 중으로 표시했다. 읽기 전용 리플레이로 9개 파일의 블록 해제 상태를 확인했다.

5단계에서 F1의 외부 extent 리프에 기록된 5개 구간을 원래 리프 블록 없이 저널 사본에서 읽었다. F4에는 513블록 NumPy 파일의 간접 블록이 남았다. MAT v5 일반·압축 파일에서 변수명 `signal`을 읽었다. F1의 MATLAB 7.3 파일은 오프셋 512에 HDF5 서명이 있으며 EOF에 유저블록 길이가 포함된다. 주소 폭 8바이트에서 EOF 필드 위치는 버전 0·1·2/3 순서로 0x28·0x2C·0x1C다.

## 파티션 표와 컨테이너 표지

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| MBR | 446부터 16바이트씩 네 항목: 상태 0, 종류 4, 첫 섹터 8/u32, 섹터 수 12/u32. 510에 서명 55 AA. 종류 0xEE는 GPT 보호 항목, 0x05·0x0F·0x85는 확장 파티션 | PC의 전통적인 파티션 기록. 시험에서 만든 이미지로 확인. fdisk가 쓴 표와는 대조하지 않음 |
| 확장 부트 기록 | 같은 배치. 0번 항목은 이 기록 기준의 논리 파티션, 1번 항목은 확장 파티션 기준으로 다음 기록을 가리킴 | 같음 |
| GPT 헤더 | 0에 "EFI PART", 헤더 크기 12/u32, 헤더 CRC-32 16/u32, 자기 LBA 24/u64, 예비 LBA 32/u64, 항목 배열 LBA 72/u64, 항목 수 80/u32, 항목 크기 84/u32, 항목 배열 CRC-32 88/u32. 주 헤더는 LBA 1, 예비는 마지막 LBA | UEFI 명세 2.10의 5.3절. CRC-32는 "123456789"의 표준값으로 확인. 파티션 도구가 쓴 표와는 대조하지 않음 |
| GPT 항목 | 종류 GUID 0/16바이트, 첫 LBA 32/u64, 마지막 LBA 40/u64(포함), 이름 56/72바이트 UTF-16LE | 같음 |
| Ext 식별 정보 | 상태 0x3a/u16, 오류 처리 0x3c/u16, 만든 OS 0x48/u32, 이 사본의 블록 그룹 0x5a/u16, UUID 0x68/16바이트, 볼륨 이름 0x78/16바이트 | 커널 슈퍼블록 표. 1 KiB 블록 시험 자료에서 그룹 0, 1, 3의 값과 UUID를 읽음: 주 사본과 예비 사본이 각자의 그룹 번호와 같은 UUID를 가짐 |
| LVM2 | 앞 네 개의 512바이트 섹터 가운데 하나의 처음에 "LABELONE", 24바이트 뒤에 "LVM2 001" | LVM2 디스크 형식 설명. 실제 물리 볼륨으로는 미검증 |
| LUKS, BitLocker | 0에 "LUKS" BA BE, 3에 "-FVE-FS-" | LUKS 디스크 형식 명세, BitLocker 볼륨 헤더. 실제 볼륨으로는 미검증 |
| Linux md | 매직 a92b4efc(리틀엔디언)와 주 판 1이 0(1.1), 4096(1.2), 또는 끝에서 8~12 KiB 앞의 4 KiB 경계(1.0)에. 주 판 0은 64 KiB로 맞춘 마지막 블록(0.90)에 | Linux RAID 슈퍼블록 형식. 실제 구성원으로는 미검증 |
| 고정 VHD 꼬리(시험 전용) | 원시 이미지 뒤 512바이트, 빅엔디언, 0에 "conectix", 디스크 종류 2, 64에 1의 보수 검사합 | Microsoft 가상 하드 디스크 이미지 형식 명세. CI에서 Windows가 붙여 보기 전까지 미검증 |

## FAT12, FAT16, FAT32, exFAT

모든 값은 리틀엔디언이다. 부트 섹터와 디렉터리 항목의 오프셋은 각자의 시작 기준이다. 클러스터 N은 힙 시작에서 클러스터 크기의 (N - 2)배만큼 뒤에서 시작한다. 모든 줄은 시험이 규격대로 한 바이트씩 만든 그림 파일로만 확인했다. Windows, macOS, 카메라, mkfs.fat, mkexfatfs가 만든 볼륨과는 대조하지 않았다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| FAT 부트 섹터(BPB) | 점프 0(EB xx 90 또는 E9), 섹터당 바이트 11/u16(512~4096), 클러스터당 섹터 13/u8(2의 거듭제곱), 예약 섹터 14/u16(0 아님), FAT 수 16/u8, 루트 항목 수 17/u16(FAT32는 0), 전체 섹터 19/u16 또는 32/u32, 미디어 21/u8(F0 또는 F8~FF), FAT 크기 22/u16 또는 36/u32, 510에 55 AA | fatgen103 3.1~3.3절 |
| FAT 종류 | 클러스터 수 = (전체 - 예약 - FAT 수 x FAT 크기 - 루트 섹터) / 클러스터당 섹터. 4085 미만 FAT12, 65525 미만 FAT16, 그 밖은 FAT32. 54나 82의 종류 글자는 무시 | fatgen103 4절 |
| FAT32 확장 BPB | 플래그 40/u16(비트 7: 활성 FAT 하나, 비트 0~3: 어느 것), 루트 클러스터 44/u32, FSInfo 섹터 48/u16, 예비 부트 섹터 50/u16(보통 6), 부트 서명 66(29), 볼륨 ID 67/u32, 이름 71/11바이트. FAT12/16: 서명 38, 볼륨 ID 39/u32, 이름 43/11바이트 | fatgen103 3.2, 3.3절 |
| FSInfo | 0에 41615252, 484에 61417272, 508에 AA550000. 참고값일 뿐이라 쓰지 않음 | fatgen103 5절 |
| FAT 항목 | FAT12는 12비트씩 붙여 저장(항목 N은 N + N/2, 홀수 항목은 4비트 오른쪽), FAT16은 u16, FAT32는 u32의 아래 28비트. 0 빈 것, FF7/FFF7/0FFFFFF7 불량, FF8 이상/FFF8 이상/0FFFFFF8 이상 연결 끝. 항목 1의 비트 15(FAT16)나 비트 27(FAT32)이 0이면 깨끗이 떼지 않음, 비트 14나 26이 0이면 디스크 오류가 있었음 | fatgen103 4절 |
| 디렉터리 항목 32바이트 | 이름 0/11바이트(첫 바이트 E5 지움, 00 끝, 05는 E5를 뜻함), 속성 11(10 폴더, 08 이름표, 0F 긴 이름), 첫 클러스터 위 20/u16(FAT32만), 쓴 시각 22/u16, 쓴 날짜 24/u16, 첫 클러스터 아래 26/u16, 크기 28/u32. 날짜 비트 15~9 1980년부터 해, 8~5 달, 4~0 날. 시각 15~11 시, 10~5 분, 4~0 2초 단위 | fatgen103 6절 |
| 긴 이름 항목 | 순서 0(40은 마지막 조각, 지우면 E5), 글자 1/10바이트, 속성 11(0F), 종류 12(0), 체크섬 13, 글자 14/12바이트, 클러스터 26/u16(0), 글자 28/4바이트. 항목마다 UTF-16 13개, 0000 다음 FFFF로 채움. 체크섬은 짧은 이름 11바이트에 대해 합 = 한 비트 오른쪽 회전(합) + 바이트 | fatgen103 7절 |
| exFAT 주 부트 섹터 | 점프 EB 76 90, 3에 "EXFAT   ", 11부터 0인 53바이트, 볼륨 길이 72/u64 섹터, FAT 위치 80/u32, FAT 길이 84/u32, 힙 위치 88/u32, 클러스터 수 92/u32, 루트 클러스터 96/u32, 일련번호 100/u32, 판 104/u16, 볼륨 플래그 106/u16(비트 0 활성 FAT, 비트 1 깨끗하지 않음), 섹터 크기 지수 108(9~12), 클러스터당 섹터 지수 109(합 25 이하), FAT 수 110(1 또는 2), 사용률 112, 510에 55 AA | exFAT 규격 3.1절 |
| exFAT 부트 체크섬 | 섹터 0~10을 합 = 한 비트 오른쪽 회전(합) + 바이트로 더하되 106, 107, 112바이트는 건너뜀. 섹터 11이 그 u32를 되풀이. 예비 부트 영역은 섹터 12~23 | exFAT 규격 3.4절 |
| exFAT FAT | u32 항목. 0 빈 것, FFFFFFF7 불량, FFFFFFFF 연결 끝. 비트맵이 비었다고 하는 클러스터의 값은 정해져 있지 않음 | exFAT 규격 4.1절 |
| exFAT 항목 종류 | 비트 7 InUse(지우면 0), 81 할당 비트맵(첫 클러스터 20/u32, 길이 24/u64, 바이트 0의 비트 0이 클러스터 2), 82 대문자 표(체크섬 4/u32, 첫 클러스터 20, 길이 24), 83 볼륨 이름(글자 수 1, 2부터 UTF-16), 85 파일, C0 스트림 확장, C1 파일 이름, 00 디렉터리 끝 | exFAT 규격 6.2, 7.1, 7.2, 7.3절 |
| exFAT 파일 항목 | 보조 항목 수 1, 묶음 체크섬 2/u16(묶음의 모든 항목에 대한 16비트 회전 합, 2·3바이트 제외), 속성 4/u16(10 폴더), 고친 시각 12/u32, 10ms 단위 21, UTC 차이 23(비트 7 유효, 비트 0~6 부호 있는 15분 단위). 시각 비트 31~25 1980년부터 해, 24~21 달, 20~16 날, 15~11 시, 10~5 분, 4~0 2초 단위 | exFAT 규격 6.3, 7.4절 |
| exFAT 스트림 확장 | 플래그 1(비트 0 할당 가능, 비트 1 NoFatChain), 이름 길이 3, 이름 해시 4/u16(대문자로 바꾼 이름의 아래·위 바이트 순 16비트 회전 합), 유효 데이터 길이 8/u64, 첫 클러스터 20/u32, 데이터 길이 24/u64. 파일 이름 항목은 2부터 UTF-16 15개씩 | exFAT 규격 7.6, 7.7절 |
| exFAT 대문자 표 | 글자마다 u16. FFFF 다음 수만큼은 자기 자신으로 바뀜. 체크섬은 부트 체크섬과 같은 방식으로 모든 바이트에 대해 | exFAT 규격 7.2절 |

[fatgen103](https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc) · [exFAT 파일 시스템 규격](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification)

만든 그림 파일로 시험한 값: 512바이트 클러스터 2,847개의 FAT12, 4,200개의 FAT16, 65,600개의 FAT32, 4 KiB 클러스터 1,024개와 60바이트로 압축한 대문자 표를 가진 exFAT. exFAT에는 NoFatChain 파일과 FAT로 연결된 조각난 파일을 넣었다.

## HFS+와 HFSX (Apple TN1150)

모든 값은 빅엔디언이다(단, HFS+ 저널은 `0x04`의 `endian` 표시가 리틀엔디언이면 리틀엔디언으로 읽는다). 아래 위치 값은 모두 공개 규격인 Apple 기술 문서 TN1150(「HFS Plus Volume Format」)에서만 가져왔고 GPL 소스는 보지 않았다. 모든 줄은 시험에서 바이트 단위로 만든 그림 파일로만 확인했으며, macOS가 실제로 만든 볼륨과는 아직 대조하지 않았다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| HFS 래퍼 MDB | 서명 `BD` 0x00/u16, 할당 블록 크기 0x14/u32, 첫 블록 섹터 0x1C/u16, 내장 서명 `H+`/`HX` 0x7C/u16, 시작 블록 0x7E/u16, 블록 수 0x80/u16 | Apple TN1150 |
| 볼륨 헤더(512 B, +1024, 예비는 끝 − 1024) | 서명 0x00/u16(`H+` v4 / `HX` v5), 판 0x02/u16, 속성 0x04/u32(비트 8 언마운트, 비트 13 저널), journalInfoBlock 0x0C/u32, 시각 0x10/0x14(1904-01-01 UTC부터 초), 파일/폴더 수 0x20/0x24, blockSize 0x28/u32, totalBlocks 0x2C/u32, freeBlocks 0x30/u32, nextCatalogID 0x40/u32, allocation/extents/catalog/attributes 포크 0x70/0xC0/0x110/0x160(각 80 B) | Apple TN1150 |
| ForkData·Extent | logicalSize 0x00/u64, clumpSize 0x08/u32, totalBlocks 0x0C/u32, 인라인 조각 8개 0x10(startBlock u32, blockCount u32) | Apple TN1150 |
| 할당 비트맵 | 상위 비트 우선(MSB-first): 블록 `b`는 바이트 `b / 8`의 비트 `7 - (b % 8)` | Apple TN1150 |
| B-tree 마디·헤더 | 기술자(14 B): fLink 0x00/u32, bLink 0x04/u32, 종류 0x08/i8(−1 리프, 0 색인, 1 헤더, 2 지도), 높이 0x09/u8, 기록 수 0x0A/u16. 끝에서 거꾸로 쌓이는 u16 위치 표. 헤더 기록(106 B): 깊이 0x00/u16, rootNode 0x02/u32, leafRecords 0x06/u32, firstLeaf 0x0A/u32, nodeSize 0x12/u16, totalNodes 0x16/u32, keyCompareType 0x25/u8(`0xBC` 대소문자 구분 HFSX, `0xCF` 대소문자 무시 HFS+), 속성 0x26/u32(비트 1 큰 키) | Apple TN1150 |
| 목록(Catalog) 기록 | 키: keyLength u16, parentID u32, UTF-16BE 이름 길이 u16 + 글자. 폴더(0x0001, 88 B): folderID 0x08/u32, 시각 0x0C/0x10. 파일(0x0002, 248 B): fileID 0x08/u32, 시각 0x0C/0x10, owner/group/mode/special 0x20/0x24/0x2A/0x2C, Finder type/creator 0x30/0x34(하드 링크는 `hlnk`/`hfs+`, `HFS+ Private Data/iNode<N>` 참조), dataFork 0x58, resourceFork 0xA8 | Apple TN1150 |
| Extents Overflow | 키: keyLength u16(10), forkType u8(0x00 데이터, 0xFF 리소스), pad u8, fileID u32, startBlock u32. 값: 조각 8개(64 B) | Apple TN1150 |
| 저널 | `JournalInfoBlock`: flags 0x00/u32(비트 0 내부, 비트 1 외부 장치, 비트 2 초기화 필요), offset 0x24/u64, size 0x2C/u64. `journal_header`: magic 0x00(`0x4A4E4C78`), endian 0x04(`0x12345678`), start 0x08/u64, end 0x10/u64, size 0x18/u64, blhdr_size 0x20/u32, checksum 0x24/u32, jhdr_size 0x28/u32, 선택 sequence_num 0x2C/u32. `block_list_header`: max_blocks 0x00/u16, num_blocks 0x02/u16, bytes_used 0x04/u32, checksum 0x08/u32, `binfo[]` 0x10(각 16 B: bnum u64 512바이트 섹터, bsize u32, next u32). 검사합: `cksum = (cksum << 8) ^ (cksum + byte)`, 끝에서 `~cksum` | Apple TN1150 |

## APFS (Apple File System Reference)

모든 값은 리틀엔디언이다. 위치 값은 공개 규격인 Apple 「Apple File System Reference」와 BSD-3-Clause 공개 LZFSE 참고 규격(`docs/licenses/lzfse.txt`)에서만 가져왔고 GPL 소스는 보지 않았다. 합성 이미지 검증은 `src/fs_mac/tests.rs`에 있으며(`OMAP_VAL_DELETED` 삭제 표식 처리, `apfs_num_snapshots` `0xD8` 수정, 가상 `xp_desc_blocks` MSB 보호 포함), 실제 macOS `hdiutil create -fs APFS`(`UDRW`·`UDZO`) 대조 검증은 `tests/os_interop.rs::real_macos_apfs_hdiutil_interop`에 추가되어 `.github/workflows/portable.yml`(`interop (macos-latest)`)에서 자동 실행된다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| `obj_phys_t` (32 B) | Fletcher-64 검사합 0x00/u64(8바이트 이후 `0xFFFFFFFF` 나머지 계산), oid 0x08/u64, xid 0x10/u64, type 0x18/u32(하위 16비트), subtype 0x1C/u32 | Apple File System Reference |
| `nx_superblock_t` | 매직 `"NXSB"` 0x20/u32, block_size 0x24/u32, block_count 0x28/u64, UUID 0x48/16 B, xp_desc_blocks 0x68/u32, xp_desc_base 0x70/u64, xp_desc_index 0x88/u32, xp_desc_len 0x8C/u32, spaceman_oid 0x98/u64, omap_oid 0xA0/u64, max_file_systems 0xB4/u32, fs_oid[] 0xB8 | Apple File System Reference |
| `omap_phys_t` (88 B) | flags 0x20/u32, tree_oid 0x30/u64. 키 `(oid u64, xid u64)`, 값 `(flags u32, size u32, paddr u64)` | Apple File System Reference |
| `apfs_superblock_t` | 매직 `"APSB"` 0x20/u32, fs_index 0x24/u32, meta_crypto 0x60(20 B), omap_oid 0x80/u64, root_tree_oid 0x88/u64, extentref_tree_oid 0x90/u64, snap_meta_tree_oid 0x98/u64, num_snapshots 0xD8/u64, vol_uuid 0xF0/16 B, fs_flags 0x108/u64(`0x01` 비암호화, `0x08` 단일 키, `0x10` 키백), volname 0x2C0/256 B | Apple File System Reference |
| `btree_node_phys_t` (56 B) | flags 0x20/u16(1 루트, 2 리프, 4 고정 KV), level 0x22/u16, nkeys 0x24/u32, table_space 0x28(off/len u16), free_space 0x2C. 목차(TOC) 0x38(4 B `kvoff_t` 또는 8 B `kvloc_t`). 루트 마디 끝 40 B에 `btree_info_t` | Apple File System Reference |
| FS-tree 기록 | 키 헤더 u64: 상위 4비트 종류(1 스냅샷 메타, 3 inode, 4 확장 속성, 8 파일 조각, 9 디렉터리 기록), 하위 60비트 객체 ID. inode(92 B + `xf_blob_t`), 해시 디렉터리 기록(len/hash u32 + UTF-8 이름), 파일 조각(logical u64 → len/flags u64 + phys_block u64), 확장 속성(인라인 또는 스트림), 스냅샷 메타(sblock_oid, 이름) | Apple File System Reference |
| `com.apple.decmpfs` | 매직 `"fpmc"` 0x00/u32, 종류 0x04/u32(3/4 zlib, 7/8 LZVN, 11/12 LZFSE), 원래 크기 0x08/u64. 종류 4는 빅엔디언 리소스 포크 헤더 + 리틀엔디언 `(off, len)` 표, 종류 8/12는 리틀엔디언 u32 청크 위치 표. LZFSE는 `bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$` 블록 지원 | Apple BSD-3-Clause LZFSE 공개 규격(`docs/licenses/lzfse.txt`) |

[Apple TN1150](https://developer.apple.com/library/archive/technotes/tn/tn1150.html) · [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) · [Apple LZFSE (BSD-3-Clause)](https://github.com/lzfse/lzfse)

## NTFS

모든 정수 값은 리틀엔디언이다. 아래 오프셋은 각 구조체의 시작 기준이며 상수는 `src/fs_ntfs/layout.rs`에 있다. 모든 항목은 공개 온디스크 문서를 바탕으로 `tests/common/ntfs.rs`가 만든 합성 디스크 이미지로만 확인했다. GPL 소스는 읽지 않았으며, Windows나 `mkntfs`가 만든 실제 볼륨은 아직 시험하지 않았다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| 부트 섹터(BPB) | 점프 0(3바이트), OEM ID 3/8바이트(`"NTFS    "`, BitLocker는 `"-FVE-FS-"`), 섹터당 바이트 0x0B/u16(512~4096), 클러스터당 섹터 0x0D/u8(2의 거듭제곱 또는 음수 `i8`의 `2^\|n\|`), 예약 섹터 0x0E/u16(0), 전체 섹터 0x28/u64, `$MFT` LCN 0x30/u64, `$MFTMirr` LCN 0x38/u64, MFT 기록 크기 0x40/i8, 인덱스 블록 크기 0x44/i8(음수 `n`은 `2^\|n\|`바이트), 볼륨 일련번호 0x48/u64, 서명 `55 AA` 0x1FE | Microsoft NTFS 기술 참고 자료. 예비 부트 섹터는 볼륨 마지막 섹터 |
| MFT `FILE` 기록 | 매직 `"FILE"` 0, USA 위치 0x04/u16, USA 개수 0x06/u16, `$LogFile` 순서 번호(LSN) 0x08/u64, 순서 번호 0x10/u16, 링크 수 0x12/u16, 첫 속성 위치 0x14/u16, 플래그 0x16/u16(`0x0001` 사용 중, `0x0002` 폴더), 사용 바이트 0x18/u32, 할당 바이트 0x1C/u32, 기본 기록 참조 0x20/u64(아래 48비트 기록 번호, 위 16비트 순서 번호) | 공개 NTFS 문서. USA 픽스업 보폭은 4K 섹터에서도 항상 512바이트 |
| 속성 머리글 | 종류 0x00/u32(`0xFFFFFFFF` 끝), 길이 0x04/u32, non-resident 0x08/u8, 이름 길이 0x09/u8(UTF-16 단위), 이름 위치 0x0A/u16, 플래그 0x0C/u16(`0x0001` 압축, `0x4000` 암호화, `0x8000` sparse), 속성 ID 0x0E/u16. resident 값 길이 0x10/u32·값 위치 0x14/u16. non-resident 최저 VCN 0x10/u64·최고 VCN 0x18/u64·run 위치 0x20/u16·압축 단위 0x22/u16·데이터 크기 0x30/u64 | 공개 NTFS 속성 형식 문서 |
| `$STANDARD_INFORMATION`(`0x10`) | 생성 0x00, 수정 0x08, MFT 변경 0x10, 접근 0x18(u64 Windows FILETIME, 1601-01-01 UTC부터 100ns 단위), 파일 속성 0x20/u32(`0x4000` 암호화) | Microsoft FILETIME·파일 속성 상수 |
| `$ATTRIBUTE_LIST`(`0x20`) | 종류 0x00/u32, 항목 길이 0x04/u16, 이름 길이 0x06/u8, 이름 위치 0x07/u8, 최저 VCN 0x08/u64, MFT 참조 0x10/u64, 속성 ID 0x18/u16 | 공개 NTFS 속성 목록 배치 |
| `$FILE_NAME`(`0x30`) | 부모 참조 0x00/u64, 시각 0x08~0x28, 실제 크기 0x30/u64, 파일 속성 0x38/u32, 이름 길이 0x40/u8(UTF-16 단위), 이름 공간 0x41/u8(0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS), UTF-16LE 이름 0x42 | 공개 NTFS 파일 이름 배치 |
| Data runlist | 머리글 바이트: 아래 4비트 길이 너비(1~8), 위 4비트 오프셋 너비(0~8, 0이면 sparse 빈 구간이며 기준 LCN을 바꾸지 않음). 부호 없는 클러스터 수 뒤 부호 있는 LCN 차이, `0x00`으로 끝 | 공개 NTFS runlist 부호화 |
| LZNT1 압축 | 16비트 청크 머리글(`0x0000` 끝, 비트 14~12 서명 `0b011`, 비트 15 압축 여부, 비트 11~0 `길이-1`). 기본 16클러스터 압축 단위(앞부분 할당 + 뒤 sparse = 압축, 전체 할당 = 비압축). 압축 청크는 LSB 기준 8비트 플래그와 동적 변위·길이 분할 | [MS-XCA §2.5.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/f3c9f72e-6059-4d4d-9682-151f5b3a0548) |
| 디렉터리 인덱스(`$INDEX_ROOT` `0x90`, `$INDEX_ALLOCATION` `0xA0`) | `$INDEX_ROOT`: 색인 속성 종류 0x00/u32, 인덱스 블록 크기 0x08/u32, 노드 머리글 0x10. `INDX` 블록: 매직 `"INDX"`, USA 0x04/0x06, VCN 0x10/u64, 노드 머리글 0x18. 항목: MFT 참조 0x00/u64, 길이 0x08/u16, 키 길이 0x0A/u16, 플래그 0x0C/u16(`0x01` 하위 VCN, `0x02` 끝), `$FILE_NAME` 키 0x10 | 공개 NTFS B+트리 인덱스 형식 |
| `$LOGGED_UTILITY_STREAM`(`0x100`) | EFS 암호화 파일의 `"$EFS"` 스트림(`FILE_ATTRIBUTE_ENCRYPTED` / `ATTR_FLAG_ENCRYPTED`와 함께 표시) | 공개 NTFS·EFS 메타데이터 문서 |
| `$UsnJrnl:$J`(`USN_RECORD_V2`/`V3`) | 길이 0x00/u32, 주 판 0x04/u16(2 또는 3). V2: 파일 참조 0x08/u64, 부모 참조 0x10/u64, USN 0x18/u64, 시각 0x20/u64, 이유 0x28/u32(`0x200` `FILE_DELETE`), 속성 0x34/u32, 이름 길이 0x38/u16, 이름 위치 0x3A/u16. V3는 128비트 참조(0x08, 0x18)라 이후 필드가 +0x10 밀림 | [Microsoft USN_RECORD_V2 / V3 문서](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) |
| `$LogFile`(`RSTR`, `RCRD`) | `RSTR`: 매직 `"RSTR"`, USA 0x04/0x06, 페이지 크기 0x14/0x18, 재시작 영역 위치 0x1C/u16, 판 0x1E/0x20, `current_lsn` 0x00/u64, 클라이언트 수 0x08/u16, 배열 위치 0x1A/u16, 파일 크기 0x20/u64, `oldest_lsn` 0x00/u64. `RCRD`: 매직 `"RCRD"`, USA 0x04/0x06, `last_lsn` 0x08/u64, `next_record_offset` 0x18/u16, `last_end_lsn` 0x20/u64. 로그 기록은 `this_lsn` 0x00/u64, 데이터 길이 0x18/u32, 종류 0x20/u32 | 공개 NTFS `$LogFile` 참고 자료. Microsoft가 redo/undo 전체 재실행 규격을 공개하지 않으므로 재실행은 시도하지 않음 |

## 가상 디스크 컨테이너

모든 컨테이너 해석기는 `src/disk/container/`에 있으며 확장자가 아니라 파일 앞·뒤의 시그니처 바이트로만 자동 판별한다. GPL 소스는 읽지 않았고 새 외부 크레이트도 없다. 모든 항목은 `tests/common/containers.rs`에서 만든 합성 이미지로만 확인했으며, QEMU·Hyper-V·VMware·VirtualBox·`hdiutil`이 직접 생성한 실제 파일은 아직 시험하지 않았다.

| 형식 | 주요 필드(오프셋, 너비) | 공개 명세 |
|---|---|---|
| VHD (고정/동적) | 파일 끝 512바이트 꼬리표(빅엔디언): `"conectix"` 0x00, features 0x08/u32, 판 0x0C/u32(`0x00010000`), data offset 0x10/u64(고정은 `u64::MAX`), 현재 크기 0x30/u64, 종류 0x3C/u32(2 고정, 3 동적, 4 차분은 거부), 1의 보수 체크섬 0x40/u32. 동적 헤더(1024 B): `"cxsparse"` 0x00, BAT 위치 0x10/u64, 판 0x18/u32, 최대 항목 0x1C/u32, 블록 크기 0x20/u32, 체크섬 0x24/u32. BAT는 BE u32 섹터 위치(`0xFFFFFFFF` 미할당), 각 블록 앞에는 512 B로 올림한 MSB 우선 섹터 비트맵 | Microsoft *Virtual Hard Disk Image Format Specification* v1.0 |
| VHDX (고정/동적) | 리틀엔디언: 0x00에 `"vhdxfile"`. 헤더(64 KiB/128 KiB, 각 4 KiB): `"head"` 0x00, CRC-32C 0x04/u32, sequence 0x08/u64, `LogGuid` 0x30/16 B(0이 아니면 거부), log version 0x40/u16(0), version 0x42/u16(1). 영역 표(192 KiB/256 KiB, 각 64 KiB): `"regi"` 0x00, CRC-32C 0x04/u32, 항목 수 0x08/u32, 32 B 항목(BAT GUID `2DC27766-...`, Metadata GUID `8B7CA206-...`). `"metadata"`에서 File Parameters·Virtual Disk Size·Logical Sector Size를 읽는다. BAT 항목은 LE u64(하위 3비트 상태: 6 완전 존재, 7 차분 거부; 20..63비트 MiB 단위 위치), `chunk_ratio = (2^23 * logical_sector) / block_size`마다 비트맵 슬롯이 끼어든다 | Microsoft `[MS-VHDX]` Virtual Hard Disk v2 규격 |
| QCOW / QCOW2 (v1~v3) | 빅엔디언: 매직 `"QFI\xfb"` 0x00, 판 0x04/u32(1~3), backing 위치·크기 0x08/0x10(0이 아니면 거부). v1: 크기 0x18/u64, `cluster_bits` 0x20/u8, `l2_bits` 0x21/u8, `crypt_method` 0x24/u32, `l1_table_offset` 0x28/u64(압축 비트 63, shift `63 - cluster_bits`). v2/v3: `cluster_bits` 0x14/u32, 크기 0x18/u64, `crypt_method` 0x20/u32, `l1_size` 0x24/u32, `l1_table_offset` 0x28/u64. v3는 `incompatible_features` 0x48/u64(dirty는 `CONTAINER_DIRTY` 경고, corrupt/external-data/extended-L2 거부), `header_length` 0x64/u32, `compression_type` 0x68/u8(0 zlib deflate만 허용, zstd 거부). L2 비트 62 압축은 `x = 62 - (cluster_bits - 8)` 및 `flate2::read::DeflateDecoder`, 비트 0은 0 클러스터 | QEMU `docs/interop/qcow2.txt` 및 공개 QCOW v1 형식 |
| VMDK (`KDMV` sparse / streamOptimized / flat) | Sparse 헤더(512 B LE): `"KDMV"` 0x00, 판 0x04/u32(1~3), flags 0x08/u32(비트 16 압축, 비트 17 마커), 용량 0x0C/u64 섹터, `grainSize` 0x14/u64 섹터, `numGTEsPerGT` 0x2C/u32, `gdOffset` 0x38/u64(`u64::MAX`이면 끝 − 1536 마커 3과 끝 − 1024 꼬리 헤더 사용), `overHead` 0x40/u64 섹터, `compressAlgorithm` 0x4D/u16(0 없음, 1 zlib). GTE `0` 미할당, `1` 0 채움. 압축 grain 앞에는 12 B `(lba: u64, size: u32)` 마커 뒤 zlib 데이터. 평면 서술 파일(`# Disk DescriptorFile`)은 심볼릭 링크·경로 이탈 없는 같은 폴더의 단일 `FLAT` 일반 파일만 허용 | VMware *Virtual Disk Format 5.0* |
| VDI (고정/동적) | 리틀엔디언: 0x40에 서명 `0xbeda107f`, 판 0x44/u32(주 판 1), 종류 0x4C/u32(1 동적, 2 고정), `offBlocks` 0x154/u32, `offData` 0x158/u32, `cbDisk` 0x170/u64, `cbBlock` 0x178/u32, `cbBlockExtra` 0x17C/u32, `cBlocks` 0x180/u32. 동적 블록 지도는 LE u32 색인(`0xFFFFFFFF` 미할당, `0xFFFFFFFE` 0/discard) | VirtualBox 공개 VDI 헤더 배치 |
| DMG (Apple UDIF) | 빅엔디언: 파일 끝 512 B `koly` 꼬리표(`"koly"` 0x00, 판 0x04/u32 = 4, 헤더 크기 0x08/u32 = 512, `DataForkOffset` 0x18/u64, `DataForkLength` 0x20/u64, `XMLOffset` 0xD8/u64, `XMLLength` 0xE0/u64, `SectorCount` 0x1EC/u64). XML plist `resource-fork -> blkx -> [] -> Data`에서 base64 `mish` 헤더(204 B, `first_sector` 0x08/u64, `data_fork_offset` 0x18/u64, 청크 수 0xC8/u32)와 40 B 청크 항목(`type` 0x00, `sector_num` 0x08, `sector_count` 0x10, `comp_off` 0x18, `comp_len` 0x20)을 읽는다. `0x00000000`/`0x00000002` 0 채움, `0x00000001` raw, `0x80000005` zlib(`flate2`), `0x80000007` LZFSE(`fs_mac::apfs::decmpfs::decode_lzfse`)를 지원하며, `encrcdsa`·ADC·bzip2·LZMA/XZ는 정직하게 거부한다 | 공개 Apple UDIF `koly`/`blkx`/`mish` 배치; LZFSE BSD-3-Clause(`docs/licenses/lzfse.txt`) |
| E01 / EWF v1 (`.E01`, `.E02`~`.E99`, `.EAA`…) | 리틀엔디언: 13 B 파일 헤더(매직 `"EVF\t\r\n\xff\0"` 0x00/8 B, 필드 시작 `0x01` 0x08/u8, 1부터 시작하는 `segment_number` 0x09/u16, 필드 끝 `0x0000` 0x0B/2 B). EWF v2(`"EVF2\r\n\x81\0"`)는 `EWF_V2_UNSUPPORTED`로 정직하게 거부한다. 76 B 섹션 서술자: ASCII 종류 0x00/16 B, `next_offset` 0x10/u64, `section_size` 0x18/u64(서술자 76 B 포함), 패딩 0x20~0x48, 앞 72 B에 대한 Adler-32 0x48/u32. `header`(zlib UTF-8/ASCII)와 `header2`(zlib UTF-16LE BOM)에 탭으로 구분된 EnCase 키(`c` 사건 번호, `n` 증거 번호, `a` 설명, `e` 조사관, `t` 메모, `m` 수집 일시)가 담긴다. `volume`/`disk`/`data`(1052 B, 구형 94 B 호환): 매체 종류 0x00/u8, `chunk_count` 0x04/u32, `sectors_per_chunk` 0x08/u32, `bytes_per_sector` 0x0C/u32, `sector_count` 0x10/u64(94 B 구형은 u32), `set_id` GUID 0x40/16 B, 끝 4 B Adler-32. `table`/`table2`: `entry_count` 0x00/u32, `base_offset` 0x08/u64, 헤더 Adler-32 0x14/u32, LE u32 항목(비트 31=1이면 zlib 압축, 0이면 원본 + 뒤 LE u32 Adler-32), 끝 항목 Adler-32. `hash`(36 B: MD5 0x00/16 B, Adler-32 0x20/u32), `digest`(80 B: MD5 0x00/16 B, SHA-1 0x10/20 B, Adler-32 0x4C/u32), `next`/`done`으로 구간 종료. 다중 분할 읽기는 심볼릭 링크·경로 이탈을 거부하고 순번과 지오메트리·GUID 일치를 검증한다 | 공개 EWF v1 이진 규격(RFC 1950 Adler-32/zlib, RFC 1321 MD5; GPL 소스 미사용) |
| AFF4 v1.0 (ZIP / ZIP64) | 표준 ZIP(`PK\x03\x04`/`PK\x01\x02`/`PK\x05\x06`)과 ZIP64 EOCD(`PK\x06\x06`), Locator(`PK\x06\x07`), `0x0001` 확장 필드(비압축 u64, 압축 u64, 로컬 헤더 위치 u64). 일반 ZIP을 오인하지 않도록 `information.turtle` 항목이 있을 때만 자동 판별하며, 암호화 플래그나 암호화 RDF 형식·속성은 `AFF4_ENCRYPTED`로 정직하게 거부한다. `container.description`에 컨테이너 URN을 담고, 제한된 비재귀 Turtle RDF 해석기가 `aff4:DiskImage`/`aff4:ImageStream`/`aff4:Map` URN, `aff4:size`, `aff4:chunkSize`, `aff4:chunksPerSegment`, `aff4:compressionMethod`(`stored`, RFC 1950/1951 `deflate`/`zlib`, Snappy 블록, LZ4 블록), `aff4:stored`, `aff4:dataStream`, `aff4:hash`(MD5/SHA-1/SHA-256/SHA-512), 선택 사건 메타데이터를 읽는다. Bevy 데이터(`<prefix>/00000000`, …)는 12 B LE `.index` 항목(`offset: u64`, `length: u32`; `length == 0`이면 0 채움, `length == expected`이면 비압축 원본)과 짝지어진다. `aff4:Map`은 `<prefix>/idx`(줄바꿈 구분 대상 URN, `aff4://Zero` 지원)와 28 B LE `<prefix>/map`(`map_offset: u64`, `length: u64`, `target_offset: u64`, `target_id: u32`; 빈 구간은 0 채움)으로 매핑한다 | 공개 AFF4 v1.0 표준(aff4.org), 공개 Snappy·LZ4 블록 형식, RFC 1950/1951, RFC 1321(GPL 소스 미사용) |

## 파티션 테이블 편집 (`src/part/`)

GPT 배치는 UEFI 명세 §5.3("GUID Partition Table (GPT) Disk Layout")을, MBR 배치는 오프셋 446의 고전 16바이트 PC 파티션 항목과 오프셋 510의 `0x55 0xAA` 서명을 따른다. IEEE 802.3 CRC-32는 기존 `crate::disk::crc32`를 재사용한다. 쓰기 전 자동 백업은 `NFPART01` 형식(매직 + LE `u32` 헤더 길이 + JSON 메타데이터 + SHA-256으로 검증되는 원본 섹터 바이트)을 쓴다. GPL 소스는 읽지 않았고 새 외부 크레이트도 없다.

| 구조 | 주요 필드(오프셋, 너비) | 공개 명세 |
|---|---|---|
| 보호 MBR / PC MBR | 부트 코드 0x000(446 B, GPT 편집 시 440 B 보존), 0x1BE부터 항목 4개(각 16 B: 상태 0x00, CHS 0x01~0x04, 종류 0x04, 끝 CHS 0x05~0x08, 시작 LBA 0x08/u32 LE, 섹터 수 0x0C/u32 LE), 서명 `55 AA` 0x1FE. GPT 보호 형식은 `0xEE` | PC BIOS MBR 배치, UEFI §5.2.3 |
| GPT 헤더(주 LBA 1, 백업 마지막 LBA) | `"EFI PART"` 0x00, 판 0x08/u32(`0x00010000`), 헤더 크기 0x0C/u32(92), 헤더 CRC32 0x10/u32, `my_lba` 0x18/u64, `alternate_lba` 0x20/u64, `first_usable_lba` 0x28/u64, `last_usable_lba` 0x30/u64, 디스크 GUID 0x38/16 B, `entries_lba` 0x48/u64, 항목 수 0x50/u32(128), 항목 크기 0x54/u32(128), 항목 CRC32 0x58/u32 | UEFI 명세 §5.3.2 |
| GPT 파티션 항목 | 종류 GUID 0x00/16 B, 고유 GUID 0x10/16 B, `first_lba` 0x20/u64, `last_lba` 0x28/u64, 속성 0x30/u64, UTF-16LE 이름 0x38/72 B(36 단위) | UEFI 명세 §5.3.3 |
| `.nfpart` 백업 | 매직 `"NFPART01"` 0x00/8 B, 헤더 길이 0x08/u32 LE(1 MiB 이하), UTF-8 JSON 헤더(`schema: 1`, `disk_size`, `sector_size`, `ranges`, `payload_sha256`), 원본 섹터 페이로드 | necrofs 내부 형식(`src/part/backup.rs`) |

## XFS (v4 및 v5 CRC32C)

모든 XFS 메타데이터는 빅엔디언이다(단 `xlog_rec_header.h_crc`는 리틀엔디언 CRC32C, `XLOG_FMT_LINUX_LE` 로그 형식 헤더는 호스트 리틀엔디언). 오프셋은 공개 *XFS Algorithms & Data Structures* 명세만 따랐으며 GPL 소스는 읽지 않았고 새 외부 크레이트도 없다(CRC32C는 `fs_ext::kernel_crc32c` 재사용). `tests/xfs.rs`의 합성 v4·v5 CRC32C 이미지로 검증했고, Linux `mkfs.xfs`로 만든 실제 이미지는 아직 시험하지 않았다.

| 구조 | 주요 필드(오프셋, 너비) | 공개 명세 |
|---|---|---|
| 슈퍼블록(`XFSB`, AG 섹터 0) | 매직 `"XFSB"` 0x00/u32, `blocksize` 0x04/u32, `dblocks` 0x08/u64, `uuid` 0x20/16 B, `logstart` 0x30/u64, `rootino` 0x38/u64, `agblocks` 0x54/u32, `agcount` 0x58/u32, `logblocks` 0x60/u32, `versionnum` 0x64/u16(하위 4비트 4 또는 5), `sectsize` 0x66/u16, `inodesize` 0x68/u16, `inopblock` 0x6A/u16, `fname` 0x6C/12 B, log2 필드 0x78~0x7C, `dirblklog` 0xC0/u8, `logsectlog` 0xC1/u8, `logsectsize` 0xC2/u16, `features2` 0xC8/u32(`0x0200` ftype); v5: `features_*` 0xD0~0xE0, `sb_crc` 0xE0/u32(`0..sectsize` BE CRC32C), `sb_lsn` 0xF0/u64, `sb_meta_uuid` 0xF8/16 B | *XFS Algorithms & Data Structures* — Superblocks |
| AGF(`XAGF`, AG 섹터 1) | 매직 `"XAGF"` 0x00/u32, 판 0x04/u32(1), `seqno` 0x08/u32, `length` 0x0C/u32, `roots[3]` 0x10(bno/cnt/rmap), `levels[3]` 0x1C, `freeblks` 0x34/u32, `longest` 0x38/u32; v5: `uuid` 0x40/16 B, `lsn` 0xD0/u64, `crc` 0xD8/u32(BE CRC32C) | *XFS Algorithms & Data Structures* — AG Free Space |
| AGI(`XAGI`, AG 섹터 2) | 매직 `"XAGI"` 0x00/u32, 판 0x04/u32(1), `seqno` 0x08/u32, `length` 0x0C/u32, `count` 0x10/u32, `root` 0x14/u32(`IABT`/`IAB3`), `level` 0x18/u32, `freecount` 0x1C/u32, `unlinked[64]` 0x28/256 B; v5: `uuid` 0x128/16 B, `crc` 0x138/u32(BE CRC32C), `lsn` 0x140/u64, `free_root` 0x148/u32(`FIBT`/`FIB3`), `free_level` 0x14C/u32 | *XFS Algorithms & Data Structures* — AG Inode Management |
| 단형 B+tree | `ABTB`/`AB3B`, `ABTC`/`AB3C`, `IABT`/`IAB3`, `FIBT`/`FIB3`: v4 헤더 16 B, v5 헤더 56 B(`blkno` 0x10, `lsn` 0x18, `uuid` 0x20, `owner` 0x30/u32, `crc` 0x34/u32). 할당 항목 8 B `(startblock, blockcount)`, inode 항목 16 B `(startino, freecount/holemask, free_mask: u64)` | *XFS Algorithms & Data Structures* — B+trees |
| Inode(`IN` v2/v3) | 매직 `"IN"` 0x00/u16, `mode` 0x02/u16, `version` 0x04/u8, `format` 0x05/u8(1 local, 2 extents, 3 btree), `uid` 0x08/u32, `gid` 0x0C/u32, `nlink` 0x10/u32, `atime`/`mtime`/`ctime` 0x20/0x28/0x30(각 8 B), `size` 0x38/u64, `nblocks` 0x40/u64, `nextents` 0x4C/u32, `anextents` 0x50/u16, `forkoff` 0x52/u8(8 B 단위), `aformat` 0x53/u8, `gen` 0x5C/u32, `next_unlinked` 0x60/u32; v3(코어 176 B): `crc` 0x64/u32(`inodesize` BE CRC32C), `flags2` 0x78/u64(`0x08` bigtime), `crtime` 0x90(8 B), `ino` 0x98/u64, `uuid` 0xA0/16 B | *XFS Algorithms & Data Structures* — On-Disk Inode |
| Extent·BMAP(`BMAP`/`BMA3`) | 128비트 `xfs_bmbt_rec_t`: 비트 127 unwritten, 126..73 `startoff`(54 b), 72..21 `startblock`(52 b), 20..0 `blockcount`(21 b). 장형 헤더: v4 24 B, v5 72 B(`uuid` 0x28, `owner` 0x38/u64, `crc` 0x40/u32) | *XFS Algorithms & Data Structures* — Data Extents |
| 디렉터리 v2/v3 | 단형(`count`, `i8count`, `parent`, 항목). 데이터/단일 블록: `XD2B`/`XDB3`(단일 블록: 끝 `(count, stale)` + 리프 해시 배열), `XD2D`/`XDD3`(다중 블록 데이터). v2 헤더 16 B, v3 헤더 64 B(`crc` 0x04/u32, `owner` 0x28/u64). 보조 블록: `XD2L`/`XDL3`, `XD2N`/`XDN3`, `XD2F`/`XDF3`, `0xFEBE`/`0x3EBE` | *XFS Algorithms & Data Structures* — Directories |
| 확장 속성(xattr) | 단형(`totsize` u16, `count` u8, 항목); 리프 블록(`0xFBEE`/`0x3BEE`, v3 `xfs_da3_blkinfo` CRC 0x0C, 80 B 헤더) | *XFS Algorithms & Data Structures* — Extended Attributes |
| 순환 로그(`0xFEEDBABA`) | `xlog_rec_header_t`: 매직 `0xFEEDBABA` 0x00/u32, `cycle` 0x04/u32, `version` 0x08/u32, `len` 0x0C/u32, `lsn` 0x10/u64, `tail_lsn` 0x18/u64, `h_crc` 0x20/u32(LE CRC32C), `num_logops` 0x28/u32, `cycle_data[32]` 0x2C/128 B, `fmt` 0xAC/u32, `fs_uuid` 0xB0/16 B, `size` 0xC0/u32. op 헤더(12 B): `tid` 0x00/u32, `len` 0x04/u32, `clientid` 0x08/u8, `flags` 0x09/u8. 항목: `XFS_LI_INODE`(`0x123B`), `XFS_LI_BUF`(`0x123C`) | *XFS Algorithms & Data Structures* — Journaling Log |

## Btrfs

모든 정수 필드는 리틀엔디언이다. 아래 오프셋은 공개 Btrfs 온디스크 형식 문서(`https://btrfs.readthedocs.io/en/latest/On-disk-format.html`)와 공개 LZO 스트림 형식 설명(`docs.kernel.org/staging/lzo.html`)에서만 가져왔다. GPL 소스는 읽지 않았고 새 외부 크레이트도 없다. 모든 항목은 `tests/btrfs.rs`에서 만든 합성 Btrfs 이미지로만 확인했으며, 실제 커널 포맷 볼륨과는 아직 대조하지 않았다.

| 구조 | 오프셋과 너비 | 근거 |
|---|---|---|
| `btrfs_super_block`(64 KiB·64 MiB·256 GiB, 각 4096 B) | `csum` 0x000/32 B(0x020~0x1000 대상), `fsid` 0x020/16 B, `bytenr` 0x030/u64, `flags` 0x038/u64, 매직 `"_BHRfS_M"` 0x040/8 B, `generation` 0x048/u64, `root` 0x050/u64, `chunk_root` 0x058/u64, `log_root` 0x060/u64, `total_bytes` 0x070/u64, `bytes_used` 0x078/u64, `root_dir_objectid` 0x080/u64, `num_devices` 0x088/u64, `sectorsize` 0x090/u32, `nodesize` 0x094/u32, `stripesize` 0x09C/u32, `sys_chunk_array_size` 0x0A0/u32, `compat_flags` 0x0AC/u64, `compat_ro_flags` 0x0B4/u64, `incompat_flags` 0x0BC/u64, `csum_type` 0x0C4/u16(`0` CRC32C, `1` xxHash64, `2` SHA-256, `3` BLAKE2b 미지원), `root_level` 0x0C6/u8, `chunk_root_level` 0x0C7/u8, `dev_item.devid` 0x0C9/u64, `label` 0x12B/256 B, `sys_chunk_array` 0x32B/2048 B | Btrfs 온디스크 규격 문서 |
| `btrfs_header`(101 B = `0x65`) | `csum` 0x00/32 B(0x20~nodesize 대상), `fsid` 0x20/16 B, `bytenr` 0x30/u64, `flags` 0x38/u64, `generation` 0x50/u64, `owner` 0x58/u64, `nritems` 0x60/u32, `level` 0x64/u8(`0` 리프, `>0` 내부 노드) | Btrfs 온디스크 규격 문서 |
| `btrfs_disk_key`(17 B)·`btrfs_item`(25 B)·`btrfs_key_ptr`(33 B) | 키: `objectid` 0x00/u64, `type` 0x08/u8, `offset` 0x09/u64. 리프 `btrfs_item`: 키 + `offset` 0x11/u32(0x65 기준) + `size` 0x15/u32. 내부 `btrfs_key_ptr`: 키 + `blockptr` 0x11/u64 + `generation` 0x19/u64 | Btrfs 온디스크 규격 문서 |
| `btrfs_chunk`(48 B)·`btrfs_stripe`(32 B) | 키 종류 `228`(`CHUNK_ITEM`). 청크: `length` 0x00/u64, `owner` 0x08/u64, `stripe_len` 0x10/u64, `type` 0x18/u64(SINGLE/DUP/RAID0/RAID1/RAID10/RAID5/RAID6/RAID1C3/RAID1C4), `num_stripes` 0x2C/u16, `sub_stripes` 0x2E/u16. 스트라이프: `devid` 0x00/u64, `offset` 0x08/u64, `dev_uuid` 0x10/16 B | Btrfs 온디스크 규격 문서 |
| `btrfs_root_item`(v0 239 B / v2 439 B)·`btrfs_root_ref`(18 B + 이름) | 키 종류 `132`(`ROOT_ITEM`), `156`(`ROOT_REF`). 루트 항목: `inode` 0x00/160 B, `generation` 0xA0/u64, `root_dirid` 0xA8/u64, `bytenr` 0xB0/u64, `flags` 0xD0/u64(`1` 읽기 전용), `level` 0xEE/u8, `uuid` 0xF7/16 B, `parent_uuid` 0x107/16 B(0이 아니면 스냅샷). 루트 참조: `dirid` 0x00/u64, `sequence` 0x08/u64, `name_len` 0x10/u16, UTF-8 이름 0x12 | Btrfs 온디스크 규격 문서 |
| `btrfs_inode_item`(160 B)·`btrfs_dir_item`(30 B + 이름/값)·`btrfs_file_extent_item`(인라인 21 B / 일반 53 B) | 키 종류 `1`(`INODE_ITEM`), `24`(`XATTR_ITEM`), `84`(`DIR_ITEM`), `96`(`DIR_INDEX`), `108`(`EXTENT_DATA`). Inode: `generation` 0x00, `transid` 0x08, `size` 0x10, `nlink` 0x28/u32, `uid` 0x2C/u32, `gid` 0x30/u32, `mode` 0x34/u32, `atime`/`ctime`/`mtime`/`otime` 0x70/0x7C/0x88/0x94(각 12 B: `sec` i64 + `nsec` u32). Extent: `ram_bytes` 0x08/u64, `compression` 0x10/u8(`0` 없음, `1` zlib, `2` LZO, `3` zstd), `type` 0x14/u8(`0` 인라인, `1` 일반, `2` 사전 할당), `disk_bytenr` 0x15/u64, `disk_num_bytes` 0x1D/u64, `offset` 0x25/u64, `num_bytes` 0x2D/u64. LZO 프레이밍: LE32 `total_len` + 섹터 정렬 LE32 `seg_len` + LZO1X 페이로드 | Btrfs 온디스크 규격 문서; 공개 LZO 스트림 형식 |

## F2FS (Flash-Friendly File System, `src/fs_f2fs/`)

읽기 전용 F2FS 지원은 공개 F2FS 디스크 형식 명세(Linux 커널 `Documentation/filesystems/f2fs.rst`)와 Lee 등, "F2FS: A New File System for Flash Storage"(USENIX FAST '15)를 따른다. GPL 소스는 일절 사용하지 않았고 새 외부 크레이트도 없다(CRC-32는 초깃값 `0xF2F52010`, 다항식 `0xEDB88320`, 최종 반전 없음; LZ4는 `src/disk/container/forensic_codecs.rs` 재사용; Zstd는 내장 `zstd` 크레이트 재사용). 모든 다중 바이트 필드는 리틀엔디언, 블록 크기는 4 KiB다.

| 구조 | 주요 필드(오프셋, 너비) | 비고 |
|---|---|---|
| 슈퍼블록(`f2fs_super_block`, +1024 B / +5120 B, 3072 B) | 매직 `0xF2F52010` 0x00/u32, `major_ver`/`minor_ver` 0x04/0x06, `log_sectorsize` 0x08, `log_sectors_per_block` 0x0C, `log_blocksize` 0x10(12), `log_blocks_per_seg` 0x14, `checksum_offset` 0x20, `block_count` 0x24/u64, 세그먼트 수 0x30~0x48, 영역 시작 블록(`segment0`/`cp`/`sit`/`nat`/`ssa`/`main`) 0x48~0x60, `root_ino`/`node_ino`/`meta_ino` 0x60~0x6C, UUID 0x6C/16 B, UTF-16LE `volume_name` 0x7C/1024 B, `cp_payload` 0x680, `feature` 0x884(`F2FS_FEATURE_ENCRYPT = 0x0001`, `SB_CHKSUM = 0x0800`, `COMPRESSION = 0x2000`), `crc` 0xBFC/u32 | SB0 손상 시 SB1으로 대체하며 `BACKUP_SUPERBLOCK` 경고 |
| 이중 체크포인트 팩(`f2fs_checkpoint`, `cp_blkaddr` 및 `+blocks_per_seg`, 4096 B) | `checkpoint_ver` 0x00/u64, `user_block_count` 0x08/u64, `valid_block_count` 0x10/u64, `ckpt_flags` 0x84(`CP_UMOUNT_FLAG`, `CP_COMPACT_SUM_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`, `CP_LARGE_NAT_BITMAP_FLAG`), `cp_pack_total_block_count` 0x88, `cp_pack_start_sum` 0x8C, `sit_ver_bitmap_bytesize` 0x9C, `nat_ver_bitmap_bytesize` 0xA0, `checksum_offset` 0xA4(보통 4092), `elapsed_time` 0xA8/u64, `sit_nat_version_bitmap` 0xC0 | 최신 유효 `checkpoint_ver`가 라이브 뷰, 이전 유효 팩이 `Engine::Checkpoint` 복구를 담당. 팩 끝 백업 CP 블록의 버전을 대조 |
| NAT / SIT / SSA | NAT 항목(9 B, 블록당 455개: `version` u8, `ino` u32, `block_addr` u32), SIT 항목(74 B, 블록당 55개: `vblocks` u16 하위 10비트, MSB 우선 `valid_map` 64 B, `mtime` u64), 요약 블록(`f2fs_summary` 512 × 7 B: `nid` u32, `version` u8, `ofs_in_node` u16; 저널 개수 3584, NAT/SIT 저널 항목 3586~4091, 꼬리 `entry_type` 4091, `check_sum` 4092) | LE 버전 비트맵으로 이중 NAT/SIT 사본을 고르고 체크포인트 요약의 NAT/SIT 저널로 덮어씀. SSA 역방향 표가 `Engine::Orphan` 노드를 교차 검증 |
| 노드 블록(`f2fs_node`, 4096 B) / 아이노드(`f2fs_inode`) | 고정 헤더 0x00~0x168(`i_mode` 0x00, `i_inline` 0x03, `i_uid` 0x04, `i_gid` 0x08, `i_links` 0x0C, `i_size` 0x10/u64, `i_blocks` 0x18/u64, `i_atime`/`i_ctime`/`i_mtime` 0x20/0x28/0x30, `i_generation` 0x44, `i_flags` 0x50, `i_pino` 0x54, `i_namelen` 0x58, `i_name` 0x5C/255 B, `i_ext` 0x15C/12 B), 선택 `F2FS_EXTRA_ATTR` 0x168(`i_extra_isize`, `i_inline_xattr_size`, `i_crtime` +0x0C, `i_compress_algorithm` +0x20, `i_log_cluster_size` +0x21, `i_compress_flag` +0x22), `i_addr[]` 최대 923칸, `i_nid[5]` 4052, `node_footer` 4072(`nid`, `ino`, `flag`, `cp_ver`, `next_blkaddr`) | 직접/간접/이중간접 노드 블록은 LE u32 포인터 1018개. 인라인 페이로드는 `extra_attr` 뒤 u32 1칸부터 시작. `F2FS_ENCRYPT_FL`(`0x800`)은 `F2FS_ENCRYPTED`로 정직하게 보고 |
| 디렉터리 블록 / 인라인 디렉터리 | 일반 4 KiB 블록: 27 B LE 비트맵, 3 B 예약, 214 × 11 B `f2fs_dir_entry`(`hash_code`, `ino`, `name_len`, `file_type`), 214 × 8 B 이름 칸. 인라인은 `nr = (len * 8) / 153`칸을 끝에 배치 | `file_type`: 1 일반 파일, 2 디렉터리, 7 심볼릭 링크 |
| 압축 클러스터(`compress_data`) | `COMPRESS_ADDR`(`0xFFFFFFFE`)가 클러스터 시작 칸을 표시. 첫 물리 블록 헤더: `clen` 0x00/u32, `chksum` 0x04/u32, 예약 0x08/12 B, `cdata` 0x14~ | 알고리즘: 1 = LZ4(순수 Rust 디코더 재사용), 2 = Zstd(`zstd` 크레이트); LZO/LZO-RLE는 `F2FS_COMPRESS_UNSUPPORTED`로 정직하게 표시 |

## 볼륨 관리자와 암호화 (`src/disk/volmgr/`)

읽기 전용 볼륨 조립 및 사용자 키 기반 복호화 계층은 `src/disk/volmgr/`에 있으며 GPL 소스 코드, C 의존성, `unsafe` 코드, 새 외부 크레이트를 전혀 쓰지 않는다. 모든 암호화 연산(AES-128/256 FIPS 197, AES-XTS IEEE 1619 `plain64`, AES-CCM RFC 3610, HMAC/PBKDF2 RFC 4231/6070/7914/8018, LUKS AF-merge, BLAKE2b RFC 7693, Argon2i/Argon2id RFC 9106 v0x13, BitLocker 확장 SHA-256 KDF)은 순수 Rust로 구현하고 공식 시험 벡터로 검증했다. 합성 이미지는 `tests/unlock_volmgr.rs`에서 확인했으며, 실제 `lvm2`/`mdadm`/`cryptsetup`/BitLocker 도구가 만든 볼륨과는 아직 대조하지 않았다.

| 계층 | 주요 필드(오프셋, 너비) | 공개 규격 |
|---|---|---|
| LVM2(`lvm2.rs`) | 섹터 0~3의 `label_header`: `"LABELONE"` 0x00, `sector_xl` 0x08/u64, `crc_xl` 0x10/u32(초깃값 `0xF597A6CF`, 다항식 `0xEDB88320`, 반전 없음), `offset_xl` 0x14/u32, `"LVM2 001"` 0x18. `pv_header`: 32 B UUID(하이픈 제외), `device_size` u64, 0으로 끝나는 데이터·MDA 목록. `mda_header`(512 B): CRC 0x00/u32, `" LVM2 x[5A%r0N*>"` 0x04/16 B, 판 0x14/u32(`1`), `start` 0x18/u64, `size` 0x20/u64, `raw_locns[]` 0x28. `linear` 및 `striped` 논리 볼륨(원형 MDA 래핑 포함) 지원 | 공개 LVM2 디스크 형식 문서 |
| Linux mdadm v1.0/1.1/1.2(`mdadm.rs`) | `mdp_superblock_1`(리틀엔디언, 위치: 1.1=0, 1.2=4096, 1.0=끝에서 8~12 KiB 앞 4 KiB 경계): 매직 `0xA92B4EFC` 0x00/u32, 주 판 0x04/u32(`1`), `set_uuid` 0x10/16 B, `set_name` 0x20/32 B, `level` 0x48/i32(`0`, `1`, `5`), `layout` 0x4C/u32(RAID5 좌/우 대칭·비대칭), `size` 0x50/u64 섹터, `chunksize` 0x58/u32 섹터, `raid_disks` 0x5C/u32, `data_offset` 0x80/u64 섹터, `dev_number` 0xA0/u32, `events` 0xC8/u64, `sb_csum` 0xD8/u32(접힌 LE u32 합), `max_dev` 0xDC/u32, `dev_roles[]` 0x100/u16(`0xFFFF` 예비, `0xFFFE` 불량). RAID0, RAID1(단일 구성원 저하 모드 포함), RAID5(1개 누락 시 XOR 패리티 복원) 지원 | Linux `md_p.h` 공개 배치 |
| LUKS1·LUKS2(`luks.rs`) | LUKS1(빅엔디언, 592 B): `"LUKS\xba\xbe"` 0x00, 판 0x06/u16(`1`), 암호·모드·해시(0x08/0x28/0x48 각 32 B), `payloadOffset` 0x68/u32 섹터, `keyBytes` 0x6C/u32, `mkDigest` 0x70/20 B, `mkDigestSalt` 0x84/32 B, `mkDigestIterations` 0xA4/u32, `uuid` 0xA8/40 B, 0xD0부터 48 B 키슬롯 8개(`0x00AC71F3` 활성). LUKS2(빅엔디언, 4096 B + JSON): `"LUKS\xba\xbe"`(백업 `"SKUL\xba\xbe"`), 판 `2`, `hdr_size` 0x08/u64, `seqid` 0x10/u64, `csum_alg` 0x48/32 B, `uuid` 0xA8/40 B, `csum` 0x1C0/64 B; JSON `keyslots`(`pbkdf2`, `argon2i`, `argon2id`, `af.luks1`), `digests`(`pbkdf2`), `segments`(`aes-xts-plain64`, 512/4096 B 섹터). 오입력·누락은 비밀값 노출 없이 `UNLOCK_FAILED`(종료 코드 20)로 거부 | 공개 LUKS1 / LUKS2 디스크 형식 명세 |
| BitLocker(`bitlocker.rs`) | 부트 섹터 `"-FVE-FS-"` 0x03/8 B, 형식 GUID 0xA0, 메타데이터 블록 오프셋 0xB0/0xB8/0xC0(u64 LE). 블록 헤더(64 B): `"-FVE-FS-"` 0x00, 판 0x0A/u16, `encrypted_volume_size` 0x10/u64, `num_vol_header_sectors` 0x1C/u32, `vol_header_offset` 0x38/u64. 메타데이터 헤더(48 B, +64): `metadata_size` 0x00/u32, `header_size` 0x08/u32, `volume_guid` 0x10/16 B, `encryption_method` 0x24/u32(`0x8004` AES-128-XTS, `0x8005` AES-256-XTS). 항목: VMK(`0x0002`/`0x0008`, 복구 보호기 `0x0800`, 확장 키 `0x0003` + 16 B 솔트, AES-CCM `0x0005`: 12 B 논스 + 16 B 태그 + 암호문), FVEK(`0x0003`/`0x0005`). 48자리 복구 암호(mod-11 6자리 × 8 → 16 B → 단일 SHA-256 → `0x100000`회 확장 → AES-CCM 해제 → 재배치 볼륨 헤더를 포함한 AES-XTS 복호화). 구형 AES-CBC/Elephant 및 TPM 전용 볼륨은 `UNLOCK_FAILED`(종료 코드 20)로 정직하게 거부 | 공개 BitLocker FVE 형식 문서(RFC 3610, IEEE 1619) |
| OS 아티팩트(`src/artifacts/`) | SQLite 헤더 `"SQLite format 3\0"` 및 동반 `-wal`(`0x377F0682`/`0x377F0683`), 프리리스트 트렁크/리프 및 미할당 셀 복구(`FREELIST`/`UNALLOCATED_CELL`/`WAL_FRAME`); Windows `.lnk`(`0x4C 0x00 0x00 0x00` + ShellLink CLSID); Prefetch `.pf`(`SCCA` v17/23/26/30, `MAM\x04` 헤더 감지); 이벤트 로그 `.evtx`(`"ElfFile\0"` + `"ElfChnk\0"`); 레지스트리 하이브(`"regf"`, `hbin`, `nk`/`vk`, Run/RunOnce, ComputerName, UserAssist ROT13); NTFS `Zone.Identifier` ADS 및 macOS `com.apple.quarantine` 확장 속성 | 공개 형식 명세(SQLite, MS-SHLLINK, EVTX, regf 문서) |
| NTFS·HFS+/HFSX 쓰기(`src/fs_write/{ntfs,hfs}.rs`) | NTFS: `$MFT` 레코드(USA 픽스업), `$Bitmap` 클러스터 할당, `$INDEX_ROOT`/`$INDEX_ALLOCATION`(`INDX`+USA) 디렉터리 항목, 상주/비상주 `$DATA` 갱신. HFS+/HFSX: 볼륨 헤더(`freeBlocks`/`nextAllocation`/`fileCount`/`folderCount`/`writeCount`), 할당 파일 비트맵, 목록 B-tree 노드(삽입·삭제·분할·병합) 갱신 | 공개 NTFS 및 Apple TN1150 명세 |

## ZFS·ISO 9660·UDF·SquashFS v4 (`src/fs_zfs/`, `src/fs_iso/`, `src/fs_squashfs/`)

아래 네 가지 읽기 전용 파일시스템 지원은 공개 명세만 참고하여 순수 Rust로 구현했다. CDDL/GPL 소스는 일절 읽지 않았고 새 외부 크레이트도 추가하지 않았다(`flate2`·`zstd`·`sha2` 및 `src/disk/container/forensic_codecs.rs`의 순수 Rust LZ4 디코더 재사용). 합성 이미지 검증은 `tests/zfs_iso_squashfs.rs`에 있다. 실제 OS 도구 상호운용성 테스트(`tests/os_interop.rs`)는 ISO 9660 + Joliet + Rock Ridge(로컬 `xorriso 1.5.6`에서 순수 Joliet·공유 LBA 빈 파일까지 직접 검증 완료), SquashFS v4(`mksquashfs -comp gzip|lz4|zstd`), UDF(`mkudffs --utf8 --media-type=hd` 또는 `genisoimage -udf`)를 다루며 `.github/workflows/portable.yml`(`squashfs-tools xorriso udftools`)의 `ubuntu-latest` CI에서 실행된다. OpenZFS는 `zpool`과 `/dev/zfs`가 없는 환경에서는 계속 명세 기반 합성 이미지로만 검증된 상태다.

| 파일시스템 | 주요 구조와 필드(오프셋, 너비) | 공개 명세 |
|---|---|---|
| OpenZFS(`src/fs_zfs/`) | vdev 레이블 L0(0)·L1(256 KiB)·L2(끝−512 KiB)·L3(끝−256 KiB), 데이터 영역 시작 `0x400000`(4 MiB). 레이블 XDR `nvlist`(`+0x4000`, 112 KiB: `encoding=1`, `name`, `pool_guid`, `vdev_tree.ashift`/`type`/`children`, 끝 40 B `zio_eck_t` SHA-256). uberblock 링(`+0x20000`, 128 KiB: 매직 `0x00BAB10C`, `version` 0x08, `txg` 0x10, `timestamp` 0x20, `rootbp` 0x28/128 B, `zio_eck_t` 매직 `0x0210DA7AB10C7A11`). `blkptr_t`(128 B: `dva[3]` 0x00, `prop` 0x30(`lsize`/`psize`/`comp`/`encrypted`/`cksum`/`type`/`lvl`/`embedded`/`endian`), `birth_txg` 0x50, `cksum[4]` 0x60; Fletcher-4=7, SHA-256=8; gzip/zlib=5..13, LZ4=15 + 4 B BE 길이, zstd=16 + 8 B BE 머리글). MOS(`DMU_OST_META=1`), Object Directory(obj 1), `dsl_dir_phys_t`/`dsl_dataset_phys_t`, ZPL(`DMU_OST_ZFS=2`), `dnode_phys_t`(512 B), MicroZAP(`ZBT_MICRO`)/FatZAP(`ZBT_HEADER`/`ZBT_LEAF`), SA(`0x2F505A`) 및 레거시 znode MACB 시각 | OpenZFS On-Disk Format 공개 명세 |
| ISO 9660 + Joliet + Rock Ridge(`src/fs_iso/iso9660.rs`) | 섹터 16(`0x8000`, 2048 B)부터 `"CD001"` 볼륨 서술자: PVD(type 1: 볼륨 ID 0x28/32 B, 공간 크기 0x50/u32 LE, 블록 크기 0x80/u16 LE, 루트 항목 0x9C/34 B), SVD(type 2, Joliet 이스케이프 `"%/@"`/`"%/C"`/`"%/E"`, UTF-16BE 이름), 종결자(255). 디렉터리 항목(LBA 2/u32 LE, 길이 10/u32 LE, 시각 18/7 B, 플래그 25: `0x02` 디렉터리·`0x80` multi-extent, 이름 길이 32), Rock Ridge SUSP 항목(`NM`, `PX`, `TF`, `CE`) | ECMA-119(ISO 9660), Microsoft Joliet, IEEE P1282(RRIP/SUSP 1.12) |
| UDF 2.60(`src/fs_iso/udf.rs`) | 확장 영역(`0x8000`부터 `BEA01`/`NSR02`/`NSR03`/`TEA01`), AVDP(LBA 256, tag 2), 16 B 서술자 태그(`tag_id` 0/u16, `tag_checksum` 4/u8 mod-256 합, `desc_crc` 8/u16 CRC-ITU-T `0x1021`, `crc_len` 10/u16). VDS(PVD 1, PD 5, LVD 6), FSD(256, `root_icb` 400/16 B), File Entry(261) 및 Extended File Entry(266: `icb_tag` `alloc_type` 0=short_ad, 1=long_ad, 3=inline), FID(257), OSTA CS0 / `dstring` 압축 유니코드(8=Latin-1, 16=UTF-16BE) | ECMA-167 3rd ed. / OSTA UDF 2.60 공개 규격 |
| SquashFS v4.0(`src/fs_squashfs/`) | 오프셋 0 리틀엔디언 슈퍼블록(96 B: 매직 `"hsqs"` 0x00, `inodes` 0x04, `mkfs_time` 0x08, `block_size` 0x0C, `fragments` 0x10, `compression` 0x14(1=gzip/zlib, 5=LZ4, 6=zstd), `block_log` 0x16, `no_ids` 0x1A, 판 `4.0` 0x1C/0x1E, `root_inode` 0x20, `bytes_used` 0x28, ID/inode/dir/fragment 표 시작 0x30/0x40/0x48/0x50). 8 KiB 메타데이터 블록(2 B LE 머리글, bit 15 비압축), fragment 표 항목(16 B), 기본/확장 디렉터리·파일·심볼릭 링크 아이노드(1/2/3/8/9/10) | 공개 SquashFS v4.0 온디스크 형식 문서 |
