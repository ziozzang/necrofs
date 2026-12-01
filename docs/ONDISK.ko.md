# 디스크 구조 근거표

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
