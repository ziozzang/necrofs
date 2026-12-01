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
