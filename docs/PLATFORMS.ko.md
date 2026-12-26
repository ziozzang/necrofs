# 운영체제별 지원: Linux, macOS, Windows

necrofs는 디스크의 바이트를 직접 읽어 지워진 Ext2/3/4 파일을 복구한다. 운영체제가 Ext를 몰라도, 그 파티션을 몰라도, 파티션 장치 파일이 없어도 된다. 이 문서는 어떻게 만들었는지, 어디서 무엇이 되는지, 실제로 확인한 것이 무엇인지 적는다. [English](PLATFORMS.md)

## 만든 방식

**디스크를 마운트하지 않는다.** 복구할 디스크는 보통 마운트되어 있지 않고, necrofs도 마운트를 요구하지 않는다. 파일시스템 종류는 커널이 알려 주는 값이 아니라 슈퍼블록(파일시스템 맨 앞의 요약 기록)을 읽어 판단한다. 대상은 「디스크 또는 디스크 전체 이미지 + 시작 바이트 + 길이」다.

**핵심은 하나, 운영체제로 가는 문도 하나.** 해석, 검사, 카탈로그, 복구, 보고는 어디서나 같은 코드다. 운영체제에 매인 것은 모두 `src/safety/platform/<운영체제>/`에 있고, `safety::platform`의 이름으로만 부른다.

| 이름 | 뜻 |
|---|---|
| `devices(usb_only)` | 장치를 열지 않고 운영체제 정보로 디스크 목록을 만든다: 경로, 연결 방식, 종류, 외장 여부, 이동식 표시, 모델, 일련번호, 크기, 섹터 크기. 한 장치를 못 읽으면 목록 전체가 아니라 그 줄에만 문제를 적는다. |
| `Input::open`, `read_exact_at`, `sector_size`, `fault` | 읽기 전용으로 연 원본. 같은 경로에 다른 것이 놓였으면 열지 않는다. `fault`는 배드 섹터와 빠진 장치를 구분한다. |
| `guard::Source::resolve`, `select`, `require_unmounted`, `mounted`, `assert_not_on_source`, `guard_staging_parent`, `guard_catalog` | 원본이 쓰이는 중인지, 출력 경로가 원본 위에 있는지 판단한다. `select(시작, 길이)`는 두 판단을 고른 구간으로 좁힌다. |
| `output::{private_dir, Anchor, available_bytes, can_read, can_write_dir, same_filesystem, sqlite_uri, publish_dir, NAME_RULES, NOT_PRESERVED}` | 안전한 출력 파일 만들기와 출력 파일시스템이 담을 수 있는 것. |
| `image_export` | 새 Ext 이미지나 블록 장치로 내보내기. mke2fs와 debugfs가 필요해 Linux에서만 된다. 다른 곳에서는 이유를 밝히고 거부한다. |
| `watch::DiskWatch` | 꽂히거나 빠진 디스크. 1초마다 목록을 다시 읽어 비교한다. |
| `identity::{DiskIdentity, same_disk}` | 지금 있는 디스크가 전에 본 디스크인지: 같음, 다름, 확실하지 않음. |

운영체제는 컴파일할 때 정해지므로 읽기 경로에 동적 호출이 없다.

**구간은 디스크 자체의 바이트에서 찾는다**(`src/disk/`). MBR과 확장 파티션, GPT와 예비 표, 512·4096바이트 섹터, 통째로 파일시스템인 디스크를 읽는다. 표가 없거나 깨졌으면 Ext 슈퍼블록을 찾는다. 예비 슈퍼블록에는 그룹 번호가 적혀 있으므로 그것으로 파일시스템의 시작 위치를 계산하고, 같은 식별자(UUID)를 가진 다른 사본으로 확인한다. 예비 사본을 시작으로 착각하지 않는다. LVM, 소프트웨어 RAID, 암호화 볼륨은 알아보고 아직 읽지 못한다고 표시한다. 조작된 표(겹침, 디스크 밖, 끝없는 고리)는 쪽지를 남기고 끝나며 멈추지 않는다.

**안전 판단은 필요한 곳에서 구간 단위로 한다.** macOS와 Windows에서는 같은 디스크의 다른 파티션이 마운트되어 있는 일이 흔하다(Ext 파티션 옆의 `C:`). 마운트된 파일시스템은 그 파티션이 고른 구간과 바이트를 공유할 때만 사용 중으로 본다. 판단할 수 없으면 거부한다. 같은 디스크의 다른 파티션에 출력하는 것은 구간과 한 바이트도 겹치지 않음이 확인될 때만 허용하고 경고한다. Linux는 지금은 더 엄격하게 디스크 전체를 기준으로 판단한다.

**빠진 것은 배드 섹터가 아니다.** 배드 섹터는 0으로 채우고 기록한다. 장치가 사라졌으면 종료 코드 23으로 멈추고, 읽지 못한 부분을 복구했다고 보고하지 않는다.

**읽기.** Linux는 순차 미리 읽기를 요청한다. macOS는 raw 장치 `/dev/rdiskN`을 읽고, Windows는 `\\.\PhysicalDriveN`을 `GENERIC_READ`만으로, 캐시 관리자를 거치지 않게(`FILE_FLAG_NO_BUFFERING`, `FILE_FLAG_SEQUENTIAL_SCAN`) 연다. 장치가 이를 거부하면 보통 방식으로 다시 연다. 둘 다 섹터 단위 읽기만 받으므로 모든 요청을 섹터 전체로 넓혀 정렬된 메모리에 한 번에 최대 1 MiB씩 읽는다.

## 지원 표

「여기서 확인」은 Linux 개발 기계에서 실행했다는 뜻이다. 「CI」는 `.github/workflows/portable.yml`이 진짜 macOS·Windows 기계에서 실행한다는 뜻이며, 그 워크플로가 돌기 전까지는 그렇게 적는다. 이 표의 어떤 것도 실제 Mac, 실제 Windows PC, 실제 USB 디스크에서 실행하지 않았다.

| 기능 | Linux | macOS | Windows |
|---|---|---|---|
| 빌드 | 여기서 확인(gnu, 그리고 정적 musl. musl 실행 파일로 복구도 한 번 돌림) | 여기서 형식 검사(`cargo check`, aarch64). 빌드는 CI | 여기서 빌드·링크(x86_64 gnu, mingw). msvc는 CI |
| 이미지 파일: inspect, scan(빠른·전체), filter, timeline, journal, plan, explain, schema, agent-guide, doctor | 여기서 확인 | 같은 코드. `tests/portable.rs`가 CI에 있음, 아직 안 돌림 | 같은 코드. `tests/portable.rs`가 CI에 있음, 아직 안 돌림 |
| 이미지 파일: 폴더로 복구하고 모든 파일을 SHA-256으로 비교 | 여기서 확인 | CI, 아직 안 돌림 | CI, 아직 안 돌림 |
| 디스크 전체 이미지: 구간 목록, `--partition`, `--offset/--length` | 여기서 확인 | CI, 아직 안 돌림 | CI, 아직 안 돌림 |
| 표가 사라졌을 때의 구간(슈퍼블록 탐색, 예비 사본 되짚기) | 여기서 확인 | CI, 아직 안 돌림 | CI, 아직 안 돌림 |
| 커널의 Ext 지원 없음, Ext 도구 없음, 빈 PATH | 격리된 이름공간에서 여기서 확인 | 해당 없음(커널에 Ext 없음) | 해당 없음(커널에 Ext 없음) |
| 연결 방식·모델·일련번호가 있는 장치 목록 | 꾸민 sysfs로 단위 시험. 실제 목록은 기계 한 대에서 읽어 봄(NVMe 하나, USB 디스크 하나) | 작성함. 실행하지 않음 | 작성함. 실행하지 않음 |
| 디스크 장치 직접 읽기 | 기존 동작. 개발 중 블록 장치를 열지 않음 | `/dev/rdiskN`, 작성함. CI가 디스크 이미지를 붙임. 아직 안 돌림 | `\\.\PhysicalDriveN`, 작성함. CI가 VHD를 붙임. 아직 안 돌림 |
| 사용 중 판단 | 디스크 전체(기존) | 구간 단위. 고정 자료로 단위 시험. Mac에서 실행하지 않음 | 구간 단위. 고정 자료로 단위 시험. Windows에서 실행하지 않음 |
| 읽는 도중 빠지면 종료 코드 23 | 분류 단위 시험 | CI(강제 분리), 아직 안 돌림 | CI(강제 분리), 아직 안 돌림 |
| 출력이 담지 못하는 이름을 바꿔 쓰고 기록 | 단위 시험. `--portable-names`로 끝까지 확인 | CI, 아직 안 돌림 | CI, 아직 안 돌림 |
| 소유자, 권한 비트 | 폴더 출력에 적용하지 않음(전과 같음) | 적용하지 않음. 매니페스트에 적음 | 적용하지 않음. 매니페스트에 적음 |
| 새 Ext 이미지·블록 장치로 내보내기 | 확인(mke2fs, debugfs 필요) | 이유를 밝히고 거부 | 이유를 밝히고 거부 |
| LVM, 소프트웨어 RAID, 암호화 볼륨 | 알아봄, 못 읽음 | 알아봄, 못 읽음 | 알아봄, 못 읽음 |

속도는 어느 운영체제에서도 실제 USB 디스크로 재지 않았다.

## 운영체제별 장치 이름

이름으로 장치의 종류를 정하지 않는다. 아래 표는 답이 어디에서 오는지 적는다.

### Linux

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| USB 디스크(BOT, UAS). USB 상자 안의 NVMe·SATA도 | `sdX` | sysfs 상위 장치 가운데 subsystem이 `usb`인 것 | `usb_disks_of_every_kind_are_usb_whatever_they_are_called` | 목록만: USB 디스크 한 대가 usb, 외장, `removable` 0으로 나옴. 장치는 열지 않음 |
| SATA 디스크 | `sdX` | 상위 사슬에 `ataN` 포트와 subsystem `scsi` | `the_bus_comes_from_the_kernel_not_from_the_name` | 안 함 |
| SAS 디스크 | `sdX` | 상위 사슬에 `end_device-…` | 같음 | 안 함 |
| 디스크가 26개를 넘음 | `sdaa` | 위와 같음. 이름을 해석하지 않음 | 같음 | 안 함 |
| NVMe | `nvme0n1`, `nvme0n1p1` | 상위 사슬의 subsystem `nvme` | 같음 | 목록만: NVMe 디스크 한 대가 nvme로 나옴. 장치는 열지 않음 |
| 썬더볼트·USB4 상자의 NVMe | `nvme0n1` | 사슬에 subsystem `thunderbolt`: 외장, 연결 방식은 nvme, USB 아님 | 같음 | 안 함 |
| NVMe 다중 경로의 숨은 장치 | `nvme0c0n1` | sysfs 속성 `hidden`이 1: 목록에 넣지 않음 | `hidden_and_empty_devices_are_handled_one_by_one` | 안 함 |
| 내장 리더의 SD 카드 | `mmcblk0`, `mmcblk0p1` | /proc/devices에서 주 번호의 드라이버 이름 `mmc` | `the_bus_comes_from_the_kernel_not_from_the_name` | 안 함 |
| USB 리더의 SD 카드 | `sdX` | subsystem `usb` | 같음 | 안 함 |
| 카드 없는 카드 리더 | `sdX`, 크기 0 | `problem: no media`와 함께 목록에 넣음 | `hidden_and_empty_devices_are_handled_one_by_one` | 안 함 |
| eMMC 부트 영역 | `mmcblk0boot0` | mmc 디스크로 목록에 넣음. `rpmb`는 문자 장치라 블록 장치가 아님 | 시험 없음 | 안 함 |
| 가상 머신 디스크 | `vdX`, `xvdX` | 드라이버 `virtblk`·`xvd` 또는 subsystem `virtio`·`xen` | `the_bus_comes_from_the_kernel_not_from_the_name` | 안 함 |
| 루프, 네트워크 블록, 메모리 | `loop0p1`, `nbd0p1`, `zram0` | 주 번호의 드라이버 이름. 종류 image, network, memory. 비어 있으면 넣지 않음 | 같음 | 안 함 |
| 소프트웨어 RAID, device mapper | `md0`, `md127`, `md_d0`, `dm-N`, `/dev/mapper/…` | 드라이버 `md`·`mdp`·`device-mapper` 또는 sysfs의 `md`·`dm` 폴더. 종류 stacked | 같음 | 안 함 |
| 광학 드라이브 | `sr0` | 드라이버 `sr`. 종류 optical | 같음 | 안 함 |
| 별명 링크 | `/dev/disk/by-id/…`, `by-uuid`, `by-path`, `/dev/mapper/…` | 판단하기 전에 실제 장치로 푼다 | `scripts/test_device_input.sh`(sudo 필요) | 안 함 |
| 외장 디스크인데 `removable`이 0 | 무엇이든 | 값을 그대로 보이고 USB·외장 판단에 쓰지 않음 | USB 줄과 같음 | 안 함 |
| 장치 하나를 설명할 수 없음 | 무엇이든 | 그 줄에 `problem`을 적고 목록은 계속 | `one_broken_device_does_not_fail_the_list` | 안 함 |
| sysfs가 없음(컨테이너) | — | `--source`로 직접 적으라는 분명한 오류 | `a_missing_sysfs_is_explained` | 안 함 |

### macOS

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| 같은 디스크의 두 이름 | `/dev/diskN`, `/dev/rdiskN` | 장치 번호를 I/O 레지스트리와 맞춤. 목록에는 한 번, 읽기는 `rdisk` | CI 장치 작업 | 안 함 |
| 파티션 | `diskNsM` | 레지스트리의 `Whole`, `BSD Unit`, `Base` | `only_mounts_that_share_bytes_with_the_region_make_the_source_live`(고정 자료) | 안 함 |
| USB·SATA·NVMe·SD가 모두 `diskN` | `diskN` | 레지스트리의 `Physical Interconnect`, `Physical Interconnect Location` | `the_bus_comes_from_the_registry_not_from_the_name`(고정 자료) | 안 함 |
| APFS가 만든 합성 디스크 | `diskN` | 상위에 `AppleAPFSContainer`: 연결 방식 apfs, 종류 stacked | 같음(고정 자료) | 안 함 |
| 디스크 이미지(`hdiutil`) | `diskN` | 연결 방식 `Virtual Interface` 또는 위치 `File`: 종류 image | 같음. CI 장치 작업 | 안 함 |
| 다시 꽂으면 번호가 바뀜 | `diskN` | 같은 디스크 판단은 크기, 섹터 크기, 일련번호, 내용 표본으로 | `only_matching_contents_with_a_believable_serial_count_as_the_same_disk` | 안 함 |

### Windows

| 경우 | 보이는 이름 | 판단 근거 | 시험 | 실제 기계 확인 |
|---|---|---|---|---|
| 모든 디스크 | `\\.\PhysicalDriveN` | 디스크 장치 인터페이스로 열거. 번호가 비어 있어도 놓치지 않음 | CI 장치 작업 | 안 함 |
| 연결 방식 | 같음 | `IOCTL_STORAGE_QUERY_PROPERTY`의 버스 종류 | `the_bus_comes_from_the_driver_and_the_device_parents`(고정 자료) | 안 함 |
| SCSI로 보고되는 UAS 상자 | 같음 | 상위 장치의 인스턴스 ID가 `USB`로 시작 | 같음(고정 자료) | 안 함 |
| RAID, 저장소 공간, VHD | 같음 | 버스 종류 RAID, Spaces, FileBackedVirtual: 종류 stacked 또는 image | 같음(고정 자료) | 안 함 |
| 드라이브 문자나 볼륨 이름 | `E:`, `\\.\E:`, `\\?\Volume{GUID}\` | `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`로 디스크와 시작 바이트로 바꿈 | 시험 없음 | 안 함 |
| 여러 디스크에 걸친 볼륨 | 같음 | 이유를 밝히고 거부 | 시험 없음 | 안 함 |
| 카드 없는 카드 리더 | `\\.\PhysicalDriveN` | `problem`과 함께 목록에 넣음 | 시험 없음 | 안 함 |
| 오프라인 디스크 | 같음 | 따로 다루지 않음. 여는 오류를 그대로 알림 | 시험 없음 | 안 함 |
| 드라이브 문자가 없는 Ext 파티션 | 없음 | 물리 드라이브의 한 구간으로 읽음 | CI 장치 작업 | 안 함 |

## 실제 기계에서 확인하는 법

- 어느 운영체제든: `cargo test --test portable`이 빈 PATH로 디스크 이미지에서 전체 흐름을 실행한다.
- Mac: `sh scripts/mac_check.sh`(뒤에 `/dev/disk4` 같은 디스크를 주면 그 구간도 보여 준다).
- 가상 디스크를 붙이는 시험, 쓰고 버리는 기계에서만: `NECROFS_DEVICE_TEST=throwaway-machine sh scripts/device_test_unix.sh`(macOS, Linux) 또는 `scripts/device_test_windows.ps1`(Windows, 관리자). 그 변수가 없으면 둘 다 거부한다.
- Linux에서 교차 확인: `cargo check --target x86_64-pc-windows-gnu`에는 mingw가 필요하다. `cargo check --target aarch64-apple-darwin`에는 함께 묶는 SQLite 때문에 macOS 헤더가 있는 C 컴파일러(예: `zig cc`)가 필요하며 `CC_aarch64_apple_darwin`으로 준다.

## SQLite

SQLite는 모든 운영체제에서 실행 파일 안에 함께 빌드된다(`rusqlite`의 `bundled` 기능. SQLite는 퍼블릭 도메인, 바인딩은 MIT). 시스템 라이브러리가 필요 없다. SQLite를 함께 넣은 릴리스 실행 파일의 잰 크기: Linux glibc 5,619,664바이트, Linux 정적(musl) 5,687,504바이트, Windows(x86_64 gnu) 7,320,689바이트. SQLite를 넣지 않았을 때의 크기와 macOS 크기는 재지 않았다.
