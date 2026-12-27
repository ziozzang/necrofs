# 운영체제별 지원: Linux, macOS, Windows

necrofs는 Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, 비암호화 APFS(물리 디스크·`.img`·VM 컨테이너·E01·AFF4)에서 디스크의 바이트를 직접 읽어 생존·삭제 파일 복구, 무결성 검사, 포렌식 분석, 파티션 관리를 수행한다. 운영체제가 파일시스템이나 파티션을 몰라도, 파티션 장치 파일이 없어도 된다. 이 문서는 어떻게 만들었는지, 어디서 무엇이 되는지, 실제로 확인한 것이 무엇인지 적는다. [English](PLATFORMS.md)

## 만든 방식

**디스크를 마운트하지 않는다.** 복구할 디스크는 보통 마운트되어 있지 않고, necrofs도 마운트를 요구하지 않는다. 파일시스템 종류는 커널이 알려 주는 값이 아니라 슈퍼블록(파일시스템 맨 앞의 요약 기록)을 읽어 판단한다. 대상은 「디스크 또는 디스크 전체 이미지 + 시작 바이트 + 길이」다.

**핵심은 하나, 운영체제로 가는 문도 하나.** 해석, 검사, 카탈로그, 복구, 보고는 어디서나 같은 코드다. 운영체제에 매인 것은 모두 `src/safety/platform/<운영체제>/`에 있고, `safety::platform`의 이름으로만 부른다.

| 이름 | 뜻 |
|---|---|
| `devices(usb_only)` | 장치를 열지 않고 운영체제 정보로 디스크 목록을 만든다: 경로, 연결 방식, 종류, 외장 여부, 이동식 표시, 모델, 일련번호, 크기, 섹터 크기. 한 장치를 못 읽으면 목록 전체가 아니라 그 줄에만 문제를 적는다. |
| `disk::Selection::open(경로)` | 원본을 여는 유일한 길. 경로를 풀고, 읽기 전용으로 열고, 고른 구간(`--partition`, `--offset`, `--length`)을 찾아 읽는 쪽과 안전 판단을 모두 그 구간으로 좁힌다. |
| `Input::open`, `read_exact_at`, `sector_size`, `fault`, `present` | 읽기 전용으로 연 원본. 같은 경로에 다른 것이 놓였으면 열지 않는다. `fault`는 읽기 오류를 배드 섹터·빠진 장치·그 밖으로 나누고, `present`는 읽기가 실패할 때마다 장치가 아직 있는지 장치에 직접 묻는다. |
| `guard::Source::resolve`, `select`, `uses`, `access`, `recheck`, `warnings`, `state`, `mounted`, `assert_not_on_source`, `guard_staging_parent`, `guard_catalog` | 원본 저장소를 무엇이 쓰고 있는지, 출력 경로가 원본 위에 있는지. `uses`는 그 디스크에 마운트된 파일시스템·볼륨을 모두 `safety::access::Use`로 나열하고, `access`는 그 목록을 하나뿐인 공통 규칙(`safety::access::judge`)에 넘긴다. `select(시작, 길이)`는 두 판단을 고른 구간으로 좁힌다. `recheck`는 읽는 단계 사이에 다시 본다. |
| `output::{private_dir, Anchor, available_bytes, can_read, can_write_dir, same_filesystem, sqlite_uri, publish_dir, NAME_RULES, NOT_PRESERVED}` | 안전한 출력 파일 만들기와 출력 파일시스템이 담을 수 있는 것. |
| `image_export` | 새 Ext 이미지나 블록 장치로 내보내기. mke2fs와 debugfs가 필요해 Linux에서만 된다. 다른 곳에서는 이유를 밝히고 거부한다. |
| `watch::DiskWatch` | 꽂히거나 빠진 디스크. 1초마다 목록을 다시 읽어 비교한다. |
| `identity::{DiskIdentity, same_disk}` | 지금 있는 디스크가 전에 본 디스크인지: 같음, 다름, 확실하지 않음. |

운영체제는 컴파일할 때 정해지므로 읽기 경로에 동적 호출이 없다.

**구간은 디스크 자체의 바이트에서 찾는다**(`src/disk/`). MBR과 확장 파티션, GPT와 예비 표, 512·4096바이트 섹터, 통째로 파일시스템인 디스크를 읽는다. 표가 없거나 깨졌으면 Ext 슈퍼블록을 찾는다. 예비 슈퍼블록에는 그룹 번호가 적혀 있으므로 그것으로 파일시스템의 시작 위치를 계산하고, 같은 식별자(UUID)를 가진 다른 사본으로 확인한다. 예비 사본을 시작으로 착각하지 않는다. LVM, 소프트웨어 RAID, 암호화 볼륨은 알아보고 아직 읽지 못한다고 표시한다. 조작된 표(겹침, 디스크 밖, 끝없는 고리)는 쪽지를 남기고 끝나며 멈추지 않는다.

**원본이 쓰이는 중인지는 세 운영체제 모두 한 규칙으로 정한다.** 각 운영체제는 그 디스크를 쓰는 것들을 나열한다. Linux는 mountinfo와 sysfs에서, macOS는 마운트 표와 I/O 레지스트리에서, Windows는 볼륨 목록과 볼륨마다의 디스크 범위에서 읽는다. 그러면 공통 규칙(`safety::access`)이, 고른 구간과 겹칠 수 있는 것이 마운트되어 있지 않거나 그런 파일시스템이 모두 읽기 전용이면 받고(READ_ONLY_MOUNT 경고), 쓰기 가능하거나 판단할 수 없는 것이 있으면 종료 코드 22로 거부하면서 어디가 왜 그런지와 사용자가 할 수 있는 일을 알려 준다. 같은 디스크의 다른 파티션이 마운트되어 있는 일은 흔하다(Ext 옆의 `C:`나 EFI 파티션). 그런 것은 고른 구간과 바이트를 공유할 수 있을 때만 세고, 위치를 알 수 없으면 겹친다고 본다. 같은 디스크의 다른 파티션에 출력하는 것은 구간과 한 바이트도 겹치지 않음이 확인될 때만 허용하고 SAME_DISK_OUTPUT으로 경고한다.

**운영체제마다 보지 못하는 것.** Linux: 다른 마운트 네임스페이스의 마운트는 커널이 그 파일시스템을 활성으로 표시하면 거부하고, 그렇지 않으면 보이지 않는다. macOS: 디스크 장치 이름을 밝히지 않는 사용자 공간 드라이버로 마운트한 파일시스템. hdiutil로 붙인 디스크 이미지는 그 파일까지 추적하지 않는다. Windows: `wsl --mount`로 디스크를 붙인 WSL 2 가상 기계 안의 마운트(그때 디스크는 Windows에서 오프라인이다). 출력 디렉터리 안의 마운트된 폴더는 살피지 않는다.

**빠진 것은 배드 섹터가 아니다.** 배드 섹터는 정해진 횟수만큼 다시 읽은 뒤 0으로 채우고 기록한다. 장치가 사라졌으면 종료 코드 23(SOURCE_GONE)으로 멈추고, 읽지 못한 부분을 복구했다고 보고하지도 못 읽는 구간으로 적지도 않는다. 읽기가 실패할 때마다 장치가 아직 있는지 묻는다. Linux는 sysfs 항목과 크기를 보고, macOS는 첫 섹터를 읽어 보며(거기서는 다른 것이 답이 되지 않는다, D95), Windows는 장치의 크기 정보를 묻는다.

**끊긴 전체 검사는 어느 운영체제에서나 이어 간다.** 진행은 `<카탈로그>.progress`에 디스크의 신원(모델, 일련번호, 크기, 섹터 크기, 내용 표본)과 함께 남는다. 확실히 다른 디스크면 명령이 바로 멈추고, 같아 보이는 디스크도 전체 해시가 맞아야 이어 간다. 읽기와 해시는 표준 라이브러리의 스레드로 나눠 돌고, 빈 공간 탐색이 볼 것이 없는 구간은 두 번 읽지 않는다. 이 코드에는 운영체제에 매인 부분이 없다.

**읽기.** Linux는 순차 미리 읽기를 요청한다. macOS는 raw 장치 `/dev/rdiskN`을 읽고, Windows는 `\\.\PhysicalDriveN`을 `GENERIC_READ`만으로, 캐시 관리자를 거치지 않게(`FILE_FLAG_NO_BUFFERING`, `FILE_FLAG_SEQUENTIAL_SCAN`) 연다. 장치가 이를 거부하면 보통 방식으로 다시 연다. 둘 다 섹터 단위 읽기만 받으므로 모든 요청을 섹터 전체로 넓혀 정렬된 메모리에 한 번에 최대 1 MiB씩 읽는다.

## 지원 표

「여기서 확인」은 Linux 개발 기계에서 실행했다는 뜻이다. 「GitHub」는 `.github/workflows/portable.yml`이 GitHub의 Linux·macOS·Windows 기계에서 실행했고 통과했다는 뜻이다(마지막 고침 전의 0.3.0, 커밋 `a416cc9`). 「Mac」은 지금 판을 실제 Mac(애플 실리콘, macOS 27)에서 손으로 실행했다는 뜻이다. 그 기계들에 붙인 디스크는 시험용으로 만든 가상 디스크다. 실제 USB 디스크로는 아무것도 실행하지 않았다.

| 기능 | Linux | macOS | Windows |
|---|---|---|---|
| 빌드 | 여기서 확인(gnu, 정적 musl). GitHub | GitHub(aarch64, x86_64). Mac | GitHub(msvc) |
| 이미지 파일: inspect, scan(빠른·전체), filter, timeline, journal, plan, explain, schema, agent-guide, doctor | 여기서 확인. GitHub | GitHub. Mac | GitHub |
| 이미지 파일: 폴더로 복구하고 모든 파일을 SHA-256으로 비교 | 여기서 확인. GitHub | GitHub. Mac | GitHub |
| 디스크 전체 이미지: 구간 목록, `--partition`, `--offset/--length` | 여기서 확인. GitHub | GitHub. Mac | GitHub |
| 표가 사라졌을 때의 구간(슈퍼블록 탐색, 예비 사본 되짚기) | 여기서 확인. GitHub | GitHub. Mac | GitHub |
| 커널의 Ext 지원 없음, Ext 도구 없음, 빈 PATH | 격리된 이름공간에서 여기서 확인 | 해당 없음(커널에 Ext 없음) | 해당 없음(커널에 Ext 없음) |
| 연결 방식·모델·일련번호가 있는 장치 목록 | 실제 목록은 기계 한 대에서 읽어 봄(NVMe 하나, USB 디스크 하나). 나머지는 꾸며 낸 sysfs로 | Mac: 내장 디스크, 그 위의 APFS 디스크, 붙인 이미지가 각각 제 종류로 나옴 | GitHub: 붙인 디스크가 목록에 나옴. 붙은 표시는 비교하지 않음 |
| 디스크 장치 직접 읽기 | GitHub: 루프 장치. 복구한 파일이 일치하고 디스크는 바뀌지 않음 | GitHub: 붙인 디스크 이미지를 `/dev/rdiskN`으로, 결과 같음. Mac: `/dev/diskN`과 `/dev/diskNsM`으로도 | GitHub: VHD를 `\\.\PhysicalDriveN`으로, 결과 같음 |
| 사용 중 판단(공통 규칙 하나) | 꾸며 낸 mountinfo와 sysfs로 여기서 확인. GitHub: 쓰이지 않는 루프 장치를 그렇게 판단함 | GitHub: 쓰이지 않는 디스크는 그렇게, 시스템 디스크는 쓰이는 중으로 판단함(APFS 디스크로 물어도, 그것을 담은 디스크로 물어도) | GitHub: 쓰이지 않는 디스크는 그렇게, `C:`는 어느 이름으로 물어도 쓰이는 중으로 판단함 |
| 읽기 전용으로 마운트된 원본을 경고와 함께 받음 | 여기서 확인(꾸며 낸 mountinfo) | 규칙은 여기서 확인. Mac에서 실행하지 않음 | 규칙은 여기서 확인. Windows에서 실행하지 않음 |
| 읽는 도중 빠지면 종료 코드 23 | 흉내 낸 장치로 단위 시험 | GitHub: 종료 코드 23. 초기에 한 번 1로 끝났고(D95) 고쳤다. 고친 뒤 Mac에서 40번 모두 23, 고치기 전에는 12번 중 8번 | GitHub: 종료 코드 23, 카탈로그를 남기지 않음 |
| 끊긴 전체 검사를 이어 감. 다른 디스크는 거부 | 여기서 확인(블록 그룹 경계에서 끊기, 다른 디스크로 바꾸기) | GitHub 한 번, 그리고 Mac: 디스크를 떼었다 다시 붙이고 검사가 이어 감 | GitHub: 같음 |
| 백업 슈퍼블록과 백업 그룹 기술자. 첫 슈퍼블록 없이 찾아낸 파일시스템 읽기 | 여기서 확인. GitHub | GitHub: 파티션 표 없는 디스크를 붙여서도 확인 | GitHub: 같음 |
| 출력이 담지 못하는 이름을 바꿔 쓰고 기록 | 여기서 확인. GitHub | GitHub. Mac | GitHub |
| 소유자, 권한 비트 | 폴더 출력에 적용하지 않음(전과 같음) | 적용하지 않음. 매니페스트에 적음 | 적용하지 않음. 매니페스트에 적음 |
| 새 Ext 이미지·블록 장치로 내보내기 | 확인(mke2fs, debugfs 필요) | 이유를 밝히고 거부 | 이유를 밝히고 거부 |
| LVM, 소프트웨어 RAID, 암호화 볼륨 | 알아봄, 못 읽음 | 알아봄, 못 읽음 | 알아봄, 못 읽음 |
| 시험이 만든 exFAT, FAT32, FAT16, FAT12 그림 파일: 구간, inspect, scan, filter, dump, plan, 화면 | 여기서 확인(단위 시험과 실제 프로그램) | 컴파일만: Linux 기계에서 x86_64·aarch64 macOS용 `cargo check`와 `cargo clippy`, SQLite C 파일은 빼고. 실행 안 함 | 컴파일만: x86_64 msvc용 같은 확인, x86_64 gnu용 `cargo check`. 실행 안 함 |
| Windows, macOS, 카메라가 실제 메모리에 쓴 exFAT·FAT | 안 해 봄 | 안 해 봄 | 안 해 봄 |
| 시험이 만든 HFS+·HFSX(저널 포함)·비암호화 APFS(스냅샷·기록 시점·남은 마디·복제·`decmpfs` zlib/LZVN/LZFSE) 그림 파일 | 여기서 확인(단위 시험과 실제 프로그램) | 컴파일만(교차 확인 결과는 진행 기록 참고) | 컴파일만(교차 확인 결과는 진행 기록 참고) |
| macOS가 실제 디스크에 쓴 HFS+·HFSX·APFS | 안 해 봄 | 안 해 봄 | 안 해 봄 |
| 시험이 만든 NTFS 그림 파일(MBR, GPT, 예비 부트 섹터, 조각난 `$MFT`, sparse, LZNT1, ADS, `$ATTRIBUTE_LIST`, 지워진 MFT, `$UsnJrnl`, `$LogFile`, BitLocker, EFS): 구간, inspect, journal, timeline, scan, filter, dump, plan, 화면 | 여기서 확인(단위 시험, 퍼징, 실제 프로그램) | 여기서는 C 헤더(`ring`·SQLite) 부재로 미빌드, 실행 안 함 | `x86_64-pc-windows-gnu` 확인(`exit 0`), `msvc`는 `lib.exe` 필요, 실행 안 함 |
| Windows나 `mkntfs`가 실제로 쓴 NTFS | 안 해 봄 | 안 해 봄 | 안 해 봄 |
| 화면 | 가상 터미널로 여기서 확인. GitHub | GitHub, Mac: 가상 터미널로 확인 | GitHub: 콘솔 없이 그리기·키·마우스. 진짜 Windows 콘솔을 움직이는 시험은 없음 |
| `check`(읽기 전용·선택 `--repair`), `fs put/mkdir/rm`, `part`·`part resize`, `wipe` | 합성 이미지와 Linux Ext4 사본(해당 시 실제 `/sbin/e2fsck`, `/sbin/fsck.vfat`, `/sbin/fsck.exfat`)으로 여기서 확인 | macOS 미실행 | `x86_64-pc-windows-gnu` clippy 확인, 실행 안 함 |
| 프로 포렌식(SHA-256/SHA-1/MD5, MACB, 이상 징후, `--grep`, bodyfile, `--archive .tar.zst`, `image create --compress`) | 여기서 확인(번들 `zstd =0.14.3`/`zstd-sys =2.1.2`, BSD-3-Clause) | 5대상 라이선스 확인, 실행 안 함 | `x86_64-pc-windows-gnu` clippy 및 5대상 라이선스 확인, 실행 안 함 |
| E01(EWF v1)·AFF4 v1.0 ZIP64 컨테이너(읽기·생성) | 합성 왕복 시험으로 여기서 확인(EnCase/FTK/`aff4imager` 실물 미시험) | 5대상 라이선스 확인, 실행 안 함 | `x86_64-pc-windows-gnu` clippy 확인, 실행 안 함 |

속도는 어느 운영체제에서도 실제 USB 디스크로 재지 않았다. 잰 것은 아래 「읽는 속도」에 있다.

## 운영체제별 장치 이름

이름으로 장치의 종류를 정하지 않는다. 아래 표는 답이 어디에서 오는지 적는다. 마지막 칸은 경우마다 어떻게 확인했는지를 적는다: **진짜 기계에서 확인**(GitHub의 기계에 거기서 만든 가상 디스크를 붙여서, 또는 개발 기계에서), **꾸며 낸 자료로만 확인**(판단은 평범한 값들의 함수이고, 시험이 그런 기계가 알려 줄 값을 넣어 본다), **확인 못 함**.

### Linux

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| USB 디스크(BOT, UAS). USB 상자 안의 NVMe·SATA도 | `sdX` | sysfs 상위 장치 가운데 subsystem이 `usb`인 것 | `usb_disks_of_every_kind_are_usb_whatever_they_are_called` | **진짜 기계에서 확인**: 목록만. USB 디스크 한 대가 usb, 외장, `removable` 0으로 나옴. 장치는 열지 않음 |
| SATA 디스크 | `sdX` | 상위 사슬에 `ataN` 포트와 subsystem `scsi` | `the_bus_comes_from_the_kernel_not_from_the_name` | 꾸며 낸 자료로만 확인 |
| SAS 디스크 | `sdX` | 상위 사슬에 `end_device-…` | 같음 | 꾸며 낸 자료로만 확인 |
| 디스크가 26개를 넘음 | `sdaa` | 위와 같음. 이름을 해석하지 않음 | 같음 | 꾸며 낸 자료로만 확인 |
| NVMe | `nvme0n1` | 상위 사슬의 subsystem `nvme` | 같음 | **진짜 기계에서 확인**: 목록만. NVMe 디스크 한 대가 nvme로 나옴. 장치는 열지 않음 |
| 이름에 `p`가 붙는 파티션 | `nvme0n1p1`, `mmcblk0p1`, `loop0p1`, `nbd0p1`(`p`가 없는 `sdb1`도) | sysfs가 파티션마다 주는 `partition` 파일. 이름을 해석하지 않음 | `a_partition_is_told_by_the_kernel_not_by_the_shape_of_its_name` | 꾸며 낸 자료로만 확인 |
| 썬더볼트·USB4 상자의 NVMe | `nvme0n1` | 사슬에 subsystem `thunderbolt`: 외장, 연결 방식은 nvme, USB 아님 | 같음 | 꾸며 낸 자료로만 확인 |
| NVMe 다중 경로의 숨은 장치 | `nvme0c0n1` | sysfs 속성 `hidden`이 1: 목록에 넣지 않음 | `hidden_and_empty_devices_are_handled_one_by_one` | 꾸며 낸 자료로만 확인 |
| 내장 리더의 SD 카드 | `mmcblk0`, `mmcblk0p1` | /proc/devices에서 주 번호의 드라이버 이름 `mmc` | `the_bus_comes_from_the_kernel_not_from_the_name` | 꾸며 낸 자료로만 확인 |
| USB 리더의 SD 카드 | `sdX` | subsystem `usb` | 같음 | 꾸며 낸 자료로만 확인 |
| 카드 없는 카드 리더 | `sdX`, 크기 0 | `problem: no media`와 함께 목록에 넣음 | `hidden_and_empty_devices_are_handled_one_by_one` | 꾸며 낸 자료로만 확인 |
| eMMC 부트 영역 | `mmcblk0boot0` | 이름이 숫자로 끝나도 mmc 디스크로 목록에 넣음. `rpmb`는 문자 장치라 블록 장치가 아님 | `a_partition_is_told_by_the_kernel_not_by_the_shape_of_its_name`(`rpmb`는 시험 없음) | 꾸며 낸 자료로만 확인 |
| 가상 머신 디스크 | `vdX`, `xvdX` | 드라이버 `virtblk`·`xvd` 또는 subsystem `virtio`·`xen` | `the_bus_comes_from_the_kernel_not_from_the_name` | 꾸며 낸 자료로만 확인 |
| 루프, 네트워크 블록, 메모리 | `loop0p1`, `nbd0p1`, `zram0` | 주 번호의 드라이버 이름. 종류 image, network, memory. 비어 있으면 넣지 않음 | 같음 | **진짜 기계에서 확인**: GitHub 기계에서 루프 장치 하나를 목록에서 찾고, 읽고, 파일을 복구함. 나머지는 꾸며 낸 자료로만 |
| 소프트웨어 RAID, device mapper | `md0`, `md127`, `md_d0`, `dm-N`, `/dev/mapper/…` | 드라이버 `md`·`mdp`·`device-mapper` 또는 sysfs의 `md`·`dm` 폴더. 종류 stacked | 같음 | 꾸며 낸 자료로만 확인 |
| 광학 드라이브 | `sr0` | 드라이버 `sr`. 종류 optical | 같음 | 꾸며 낸 자료로만 확인 |
| 별명 링크 | `/dev/disk/by-id/…`, `by-uuid`, `by-path`, `/dev/mapper/…` | 판단하기 전에 실제 장치로 푼다 | `an_alias_link_names_the_same_source_as_the_path_it_points_to`(이미지 파일을 가리키는 링크로 장치 링크를 대신함). 진짜 장치 링크는 `scripts/test_device_input.sh`에만 있고, sudo가 필요해 실행하지 않음 | 꾸며 낸 자료로만 확인. 이미지 파일을 가리키는 링크로 장치 링크를 대신함 |
| 외장 디스크인데 `removable`이 0 | 무엇이든 | 값을 그대로 보이고 USB·외장 판단에 쓰지 않음 | USB 줄과 같음 | **진짜 기계에서 확인**: 목록만. 위의 USB 디스크가 0이라고 했고 그래도 외장으로 나옴 |
| 장치 하나를 설명할 수 없음 | 무엇이든 | 그 줄에 `problem`을 적고 목록은 계속 | `one_broken_device_does_not_fail_the_list` | 꾸며 낸 자료로만 확인 |
| sysfs가 없음(컨테이너) | — | `--source`로 직접 적으라는 분명한 오류 | `a_missing_sysfs_is_explained` | 꾸며 낸 자료로만 확인 |

### macOS

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| 같은 디스크의 두 이름 | `/dev/disk4`, `/dev/rdisk4` | 장치 번호를 I/O 레지스트리와 맞춤. 목록에는 한 번, 읽기는 `rdisk` | `disk4_rdisk4_and_disk4s2_name_media_by_the_registry_not_by_their_shape`, `the_list_shows_each_disk_once_and_marks_a_reader_without_media`(꾸며 낸 자료로 규칙을 시험). CI 장치 작업 | **진짜 기계에서 확인**: GitHub 기계에서 붙인 디스크 이미지가 목록에 한 번 나왔고 두 이름으로 모두 읽음 |
| 파티션 | `disk4s2`, `rdisk4s2` | 레지스트리의 `Whole`, `BSD Unit`, `Base` | 위 첫 시험. `only_mounts_that_share_bytes_with_the_region_make_the_source_live` | **진짜 기계에서 확인**: Mac에서 붙인 디스크 이미지의 파티션을 그 장치로, 두 이름 모두로 읽음 |
| USB·SATA·NVMe·SD가 모두 `diskN` | `diskN` | 레지스트리의 `Physical Interconnect`, `Physical Interconnect Location` | `the_bus_comes_from_the_registry_not_from_the_name`(꾸며 낸 자료) | Mac의 내장 디스크(Apple Fabric)는 **진짜 기계에서 확인**. USB·SATA·NVMe·SD는 꾸며 낸 자료로만 확인 |
| APFS가 만든 합성 디스크와 그 볼륨 | `diskN`, `diskNsM` | 상위에 `AppleAPFSContainerScheme`이나 `AppleAPFSContainer`: 연결 방식 apfs, 종류 stacked. 마운트된 볼륨은 컨테이너를 실제로 담은 파티션의 것으로 센다 | `the_bus_comes_from_the_registry_not_from_the_name`, `an_apfs_volume_counts_against_the_disk_that_physically_holds_it`(꾸며 낸 자료). 실제 파티션을 찾는 레지스트리 탐색은 돌린 적 없음 | **진짜 기계에서 확인**: Mac에서 APFS 디스크와 볼륨이 모두 apfs로 나옴. GitHub 기계에서 시스템 볼륨을 그것을 담은 실제 디스크의 것으로 셈 |
| 디스크 이미지(`hdiutil`) | `diskN` | 연결 방식 `Virtual Interface` 또는 위치 `File`: 종류 image | 같음. CI 장치 작업 | **진짜 기계에서 확인**: Mac에서 이미지로 나왔고 읽음 |
| 카드 없는 카드 리더 | `diskN`, 크기 0 | `problem`과 함께 목록에 넣음 | `the_list_shows_each_disk_once_and_marks_a_reader_without_media`(꾸며 낸 자료) | 꾸며 낸 자료로만 확인 |
| Ext 옆의 마운트된 파티션 | `disk4s1` | 마운트 표(`getfsstat`)를 레지스트리의 범위와 맞춤 | `only_mounts_that_share_bytes_with_the_region_make_the_source_live`, `a_read_only_mount_is_accepted_with_a_warning_as_on_every_system`(꾸며 낸 자료) | Ext 옆의 이웃으로는 꾸며 낸 자료로만 확인. 마운트된 시스템 디스크 전체는 **진짜 기계에서 확인**(GitHub) |
| 다시 꽂으면 번호가 바뀜 | `diskN` | 번호는 매번 레지스트리에서 읽는다. 같은 디스크 판단은 크기, 섹터 크기, 일련번호, 내용 표본으로 | `disk4_rdisk4_and_disk4s2_name_media_by_the_registry_not_by_their_shape`, `only_matching_contents_with_a_believable_serial_count_as_the_same_disk` | **진짜 기계에서 확인**: 검사 도중 떼었다 다시 붙였을 때 알아보고 검사를 이어 감(GitHub, Mac). 매번 같은 번호로 붙었음. 번호가 바뀌는 경우는 꾸며 낸 자료로만 |

### Windows

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| 모든 디스크 | `\\.\PhysicalDriveN` | 디스크 장치 인터페이스로 열거. 번호가 비어 있어도 놓치지 않음. 번호순으로 정렬 | `disks_are_listed_by_number_with_gaps_and_a_reader_without_media_stays_listed`(꾸며 낸 자료). CI 장치 작업 | **진짜 기계에서 확인**: GitHub 기계에서 붙인 가상 디스크(VHD)가 자기 번호로 목록에 나왔고 읽음. 검사 도중 떼었을 때 종료 코드 23 |
| 연결 방식 | 같음 | `IOCTL_STORAGE_QUERY_PROPERTY`의 버스 종류. 번호는 Windows용으로 빌드할 때 시스템 헤더와 맞는지 확인 | `the_bus_comes_from_the_driver_and_the_device_parents`(꾸며 낸 자료) | 꾸며 낸 자료로만 확인 |
| SCSI로 보고되는 UAS 상자 | 같음 | 상위 장치의 인스턴스 ID가 `USB`로 시작 | 같음(꾸며 낸 자료) | 꾸며 낸 자료로만 확인 |
| RAID, 저장소 공간, VHD | 같음 | 버스 종류 RAID, Spaces, FileBackedVirtual: 종류 stacked 또는 image | 같음(꾸며 낸 자료) | 꾸며 낸 자료로만 확인. GitHub 기계에서 VHD를 읽었지만 붙은 종류 표시는 비교하지 않음 |
| 드라이브 문자나 볼륨 이름 | `E:`, `E:\`, `\\.\E:`, `\\?\Volume{GUID}\` | 볼륨으로 연 뒤 `IOCTL_STORAGE_GET_DEVICE_NUMBER`와 `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`로 물리 드라이브와 그 위의 바이트 구간으로 바꿈 | `every_spelling_of_a_source_opens_the_right_device`, `a_drive_letter_becomes_its_disk_and_byte_range`(꾸며 낸 응답) | **진짜 기계에서 확인**: GitHub 기계에서 `C:`, `\\.\C:`, 그 `\\?\Volume{GUID}\`, 그 물리 드라이브가 모두 같은 디스크로 풀림 |
| 여러 디스크에 걸쳤거나 여러 조각인 볼륨 | 같음 | 원본으로는 이유를 밝히고 거부하며 물리 드라이브를 적으라고 안내. 이웃 볼륨으로는 디스크마다 그 위의 조각으로 센다 | `a_volume_on_several_disks_or_in_pieces_is_refused`, `a_volume_spanning_disks_counts_on_each_disk_by_its_piece_there`(꾸며 낸 응답) | 꾸며 낸 자료로만 확인 |
| 카드 없는 카드 리더 | `\\.\PhysicalDriveN` | `problem`과 함께 목록에 넣음. 다른 디스크를 판단할 때 그 볼륨은 건너뜀 | `disks_are_listed_by_number_with_gaps_and_a_reader_without_media_stays_listed`, `a_volume_that_cannot_be_placed_is_skipped_only_when_it_cannot_be_on_a_disk`(꾸며 낸 자료) | 꾸며 낸 자료로만 확인 |
| 오프라인 디스크 | 같음 | `IOCTL_DISK_GET_DISK_ATTRIBUTES`. 볼륨이 드러나지 않으므로 마운트하지 않은 것으로 읽고 보고에 `disk_offline`을 적음. WSL 2에 붙인 디스크도 똑같이 보이며 그 안의 마운트는 볼 수 없음 | `an_offline_disk_has_no_volumes_and_is_read_as_unmounted`(꾸며 낸 응답) | 꾸며 낸 자료로만 확인 |
| Ext 파티션 옆의 `C:` | `C:`, 이름 없음 | 그 디스크에 조각이 있는 모든 볼륨, 그 파일시스템과 읽기 전용 플래그 | `only_mounted_or_unknown_volumes_that_overlap_the_region_count_as_in_use`(꾸며 낸 자료) | **진짜 기계에서 확인**: GitHub 기계에서 `C:`를 그 디스크 위에서 찾아 거부함. 옆에 Ext 파티션이 있는 경우는 꾸며 낸 자료로만 |
| 드라이브 문자가 없는 Ext 파티션 | 없음 | 물리 드라이브의 한 구간으로 읽음 | CI 장치 작업 | **진짜 기계에서 확인**: GitHub 기계에서 드라이브 문자 없이 붙인 가상 디스크를 읽고 검사하고 복구함 |

## 읽는 속도

느린 디스크는 앞에서 뒤로 큰 덩어리로 읽는다. 한 번에 읽는 양은 1 MiB에서 시작해 실제 속도에 따라 256 KiB와 4 MiB 사이에서 바뀌고, 배드 섹터를 만나면 가장 작게 줄인다. 한 스레드가 많아야 네 덩어리를 앞서 읽고 다른 스레드가 해시를 계산한다. Linux 개발 기계의 내장 NVMe에 둔 이미지 파일로, 합치기 전에 잰 값이다:

| 이미지 | 검사 | 판 | 초 | 읽은 양(GiB) | 읽기 호출 | 최대 메모리(MiB) |
|---|---|---|---:|---:|---:|---:|
| 10 GiB 빈(희소) Ext4 | 전체 | 이전 | 33.1 | 39.55 | 57,242 | 6 |
| 10 GiB 빈(희소) Ext4 | 전체 | 이후 | 26.4 | 20.07 | 13,479 | 27 |
| 4 GiB 꽉 찬 Ext4 | 전체 | 이전 | 11.9 | 15.77 | 32,738 | 6 |
| 4 GiB 꽉 찬 Ext4 | 전체 | 이후 | 10.9 | 15.78 | 14,605 | 17 |
| 4 GiB 꽉 찬 Ext4 | 빠른 | 이전 | 0.10 | 0.06 | 16,448 | 4 |
| 4 GiB 꽉 찬 Ext4 | 빠른 | 이후 | 0.05 | 0.00 | 5 | 6 |

함께 쓰는 기계라 시간은 20%쯤 흔들린다. 읽은 양과 호출 수는 흔들리지 않는다. 꽉 찬 디스크의 전체 검사는 여전히 디스크를 네 번쯤 읽는다(해시 두 번, 탐색 두 번). 초당 100 MB를 주는 디스크라면 1 TB에 약 11시간이다. 이것은 계산이지 측정이 아니다: **실제 USB 디스크로는 재지 않았다.**

## 실제 기계에서 확인하는 법

- 어느 운영체제든: `cargo test --test portable`이 빈 PATH로 디스크 이미지에서 전체 흐름을 실행한다. `cargo test --bin necrofs`는 어느 운영체제에서 돌리든 세 운영체제의 규칙을 꾸며 낸 자료로 시험한다.
- Mac: `sh scripts/mac_check.sh`(뒤에 `/dev/disk4` 같은 디스크를 주면 그 구간도 보여 준다).
- 가상 디스크를 붙이는 시험, 쓰고 버리는 기계에서만: `NECROFS_DEVICE_TEST=throwaway-machine sh scripts/device_test_unix.sh`(macOS, Linux) 또는 `scripts/device_test_windows.ps1`(Windows, 관리자). 그 변수가 없으면 둘 다 거부한다.
- Linux에서 교차 확인: `cargo check --target x86_64-pc-windows-gnu`에는 mingw가 필요하다. `cargo check --target aarch64-apple-darwin`에는 함께 묶는 SQLite 때문에 macOS 헤더가 있는 C 컴파일러(예: `zig cc`)가 필요하며 `CC_aarch64_apple_darwin`으로 준다.

## SQLite

SQLite는 모든 운영체제에서 실행 파일 안에 함께 빌드된다(`rusqlite`의 `bundled` 기능. SQLite는 퍼블릭 도메인, 바인딩은 MIT). 시스템 라이브러리가 필요 없다. SQLite를 함께 넣은 릴리스 실행 파일의 잰 크기: Linux glibc 5,619,664바이트, Linux 정적(musl) 5,687,504바이트, Windows(x86_64 gnu) 7,320,689바이트. SQLite를 넣지 않았을 때의 크기와 macOS 크기는 재지 않았다.
