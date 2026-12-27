# necrofs — 시험 전략

## 7. 테스트 전략

테스트의 핵심은 "이미지 생성"과 "이미지 검증"을 분리하는 것이다. 실제 커널로 삭제한 이미지를 한 번 만들어 저장소에 넣어 두면, 이후 모든 테스트는 일반 파일을 읽기만 하므로 루트 권한 없이 어디서나 돈다.

v0.1의 루프백 통합 테스트는 매 실행마다 `losetup`과 `mount`가 필요해 일반 로컬 환경과 에이전트 샌드박스에서 돌지 않는다. 또 마운트된 상태를 스캔하므로 원본 해시 불변 검증도 성립하지 않는다.

### 7.1 4계층 구성

| 계층 | 내용 | 권한 | 실행 시점 |
| --- | --- | --- | --- |
| L0 단위 | 바이트 배열로 만든 구조체 파싱, 합성 저널 빌더, 필터 파서, 이름 추론 | 없음 | 매 커밋 |
| L1 고정 이미지 | 실제 커널로 만든 삭제 이미지(`*.img.zst`)와 정답 파일(`expected.json`) 대조 | 없음 | 매 커밋 |
| L2 오라클 대조 | `dumpe2fs`, `debugfs` 출력과 necrofs 파서 결과 비교 | 없음 (이미지 파일 대상) | 매 커밋 |
| L3 라이브 | 그 자리에서 mkfs, 마운트, 삭제, 복구 | 루트 | CI, 수동 |

### 7.2 고정 이미지 만들기 (한 번만, 권한 환경에서)

`scripts/make_fixtures.sh`가 아래를 수행한다. 이 절차는 이번 검토에서 루트 권한 컨테이너(커널 6.18)로 실제 실행해 확인했다.

1. `truncate`와 `mkfs`로 이미지 생성.
2. 루프 마운트 후 파일 생성, `sync`.
3. 언마운트하고 삭제 전 정답을 기록: 파일별 SHA-256, inode 번호, `debugfs -R "stat <경로>"`의 extent 목록.
4. 다시 마운트해 시나리오대로 삭제, `sync`, 언마운트.
5. `zstd -19`로 압축하고 `expected.json`과 함께 `tests/fixtures/images/`에 저장.

파일 내용은 반드시 압축이 잘 되는 패턴 데이터(`np.arange`, 반복 텍스트)로 만든다. 난수 데이터를 쓰면 이미지가 압축되지 않아 저장소에 넣을 수 없다. 이미지 크기는 64MiB를 기본으로 하고, 압축 후 1\~2MB를 목표로 한다.

권한 환경을 얻는 방법은 다음과 같다.

| 방법 | 실제 커널 삭제 | 저널 기록 | 비고 |
| --- | --- | --- | --- |
| 로컬 `sudo` 한 번 | 예 | 예 | 가장 단순하다. 스크립트 한 번 실행 후 결과물만 커밋한다 |
| Docker/Podman `--privileged` | 예 | 예 | 호스트 커널을 쓴다. 이번 검증이 이 형태다 |
| GitHub Actions 등 CI | 예 | 예 | 러너에 `sudo`가 있다. 산출물을 아티팩트로 내려받는다 |
| libguestfs `guestfish` | 예 | 예 | 루트 없이 QEMU 어플라이언스의 커널로 마운트한다. 이번에 실행 확인은 못 했다 |
| QEMU + 최소 리눅스 이미지 | 예 | 예 | 커널 버전을 골라 구형(5.13 미만) 동작도 만들 수 있다 |
| `fuse2fs` | 아니오 | 아니오 | 커널 코드가 아니라서 삭제 흔적이 다르다. 저널 테스트에 쓰지 않는다 |
| `debugfs -w`의 `rm` | 아니오 | 아니오 | extent가 남는 등 실제와 달라 복구가 비현실적으로 쉬워진다. 쓰지 않는다 |

`guestfish`는 다음 형태로 쓴다. Ubuntu에서는 일반 사용자가 `/boot/vmlinuz-*`를 읽을 수 없어 실패하는 경우가 있으니 astra가 첫 단계에서 동작 여부를 확인한다.

```bash
guestfish --rw -a fx.img <<'EOF'
run
mount /dev/sda /
mkdir-p /foo/bar
upload analyze.py /foo/bar/analyze.py
sync
umount-all
mount /dev/sda /
rm /foo/bar/analyze.py
umount-all
EOF
```

### 7.3 이미지 매트릭스

파일시스템 변형 4종과 시나리오 8종을 조합한다. 전부 만들 필요는 없고, S1은 4종 전부, 나머지는 ext4 기본형에서 만든다.

| 변형 | mkfs 옵션 | 확인 대상 |
| --- | --- | --- |
| F1 ext4 기본 | `mkfs.ext4` | 4K 블록, 256바이트 inode, 64비트 디스크립터, 16바이트 저널 태그 |
| F2 ext4 소형 | `mkfs.ext4 -b 1024 -I 128` | 1K 블록, `s_first_data_block=1`, BGDT 위치 |
| F3 ext4 구형 | `mkfs.ext4 -O ^64bit,^metadata_csum` | 32바이트 디스크립터, 체크섬 없는 저널 태그 |
| F4 ext3 | `mkfs.ext3` | 간접 블록, 8바이트 저널 태그 |

e2fsprogs 1.47.0에서는 128MiB 이미지도 4K 블록과 256바이트 inode로 만들어졌다. 1K 블록 경로는 옵션을 명시해야 시험된다.

| 시나리오 | 절차 | 기대 결과 |
| --- | --- | --- |
| S1 단순 삭제 | 생성, sync, 삭제, 언마운트 | 전 파일 이름과 SHA-256 일치, 상태 `VERIFIED` |
| S2 일부 덮어쓰기 | 삭제 후 새 파일을 써서 일부 블록 재할당 | 해당 파일 `PARTIAL`, 손상 구간 정확, `ok` 0건 |
| S3 저널 순환 | 삭제 후 `touch`를 수만 번 반복해 옛 트랜잭션 소멸 | 저널 엔진 0건, 작은 코드 파일은 카빙으로 내용 일치, 대체 이름 |
| S4 비정상 종료 | 삭제 직후 마운트 상태에서 이미지를 복사 | `needs_recovery` 감지, 오버레이로 읽어 S1과 같은 결과 |
| S5 내용 덮어쓰기 | 삭제 대신 `>`로 파일을 다시 씀 | 이전 판이 `PREV_VERSION`으로 복구 |
| S6 디렉토리째 삭제 | `rm -r foo` | 경로 `foo/bar/...`까지 재구성 |
| S7 깊은 extent 트리 | 두 파일에 번갈아 쓰기로 5조각 이상 단편화 | depth 1 파일을 저널 리프 사본으로 복구 |
| S8 inode 재사용 | 삭제 후 같은 디렉토리에 새 파일 생성 | generation으로 구분, 새 파일을 삭제 파일로 오인하지 않음 |

대상 파일 세트는 `.py`, `.R`, `.sh`, MATLAB `.m`, `.npy` 소형과 2MB급, `.mat` v5 비압축, `.mat` v5 압축, `.mat` v7.3(`h5py`로 `userblock_size=512` 지정)이다.

### 7.4 오라클 대조 (L2)

`debugfs`와 `dumpe2fs`는 이미지 파일을 루트 없이 읽는다. 삭제 전 이미지(`before.img`)를 함께 보관해 정답 출처로 쓴다.

| necrofs 출력 | 오라클 |
| --- | --- |
| `inspect --json`의 블록 크기, 그룹 수, 디스크립터 크기, 기능 플래그 | `dumpe2fs -h` |
| 살아 있는 inode의 extent, 크기, 시각 | `before.img`에 대한 `debugfs -R "stat <ino>"` |
| 블록 할당 여부 | `debugfs -R "testb <blk> <n>"` |
| 저널 위치, 기능 플래그 | `debugfs -R "stat <8>"`, `dumpe2fs -h`의 Journal 항목 |
| 저널에서 뽑은 삭제 전 extent | `expected.json`(삭제 전 `stat` 기록) |

`debugfs logdump`는 클린 저널에서 아무것도 보여 주지 않았다. 저널 엔진의 정답은 `expected.json`으로 한다.

### 7.5 합성 저널과 견고성 (L0)

실제 커널로 만들기 어려운 경우는 테스트 코드가 바이트를 직접 만들어 시험한다.

- 태그 형식 3종, ESCAPE 블록, 저널 끝에서 접히는 트랜잭션, 커밋 없는 트랜잭션, 체크섬 불일치 사본.
- 손상 입력: `rec_len=0`, 자기 자신을 가리키는 extent 인덱스, `eh_entries > eh_max`, 범위를 벗어난 블록 번호. 패닉이나 무한 루프 없이 오류를 반환해야 한다.
- 고정 이미지의 임의 블록을 뒤집은 변형 100개를 돌려 패닉 0건을 확인한다(`proptest`).
- 파서 진입점마다 `cargo fuzz` 타깃을 둔다. CI에서 타깃당 60초씩 돌린다.

### 7.6 안전성 테스트

- 모든 L1 테스트는 이미지를 읽기 전용 권한(0444)으로 두고, 실행 전후 SHA-256이 같은지 확인한다.
- 타겟, 카탈로그, 로그를 소스와 같은 볼륨에 지정하면 각각 종료 코드 20이 나오는지 확인한다.
- L3에서 블록 디바이스를 소스로 주고 그 위에 마운트된 경로를 타겟으로 주면 종료 코드 20이 나오는지 확인한다. 4.1의 `st_rdev` 수정을 검증하는 유일한 테스트다.

### 7.7 합격 기준

| 지표 | 기준 |
| --- | --- |
| 거짓 성공 | 전 시나리오에서 0건. `ok`인데 해시가 다른 파일이 하나라도 있으면 불합격 |
| S1, S4, S6 (F1\~F4) | 전 파일 이름과 SHA-256 일치 |
| S2 | 상태와 손상 구간이 정답과 일치 |
| S3 | 3블록 이하 코드 파일의 내용 일치율 90% 이상 |
| 소스 불변 | 전 테스트에서 이미지 해시 불변 |
| 성능 | 10GiB 스파스 이미지 스캔 5분 이내 |

### 7.8 실전 투입 전 리허설

증거 이미지를 건드리기 전에, 같은 배포판과 커널의 다른 머신에서 비슷한 크기의 파일로 삭제를 재현하고 necrofs가 복구하는지 확인한다. 고정 이미지에 없는 커널 버전 차이를 여기서 잡는다.

## 고정 시험 실행

Python 3.11 이상, zstd, dumpe2fs, debugfs를 준비해 `cargo test`를 실행한다. 기존 시험 자료가 없는 별도 체크아웃에서만 `FIXTURE_PYTHON=/path/to/python scripts/make_fixtures.sh`로 새 자료를 만든다. 생성 시 NumPy·SciPy·h5py 및 비대화형 sudo가 필요하다. 생성기는 전용 경로의 64 MiB 일반 파일과 자신이 연결한 루프·마운트를 확인한다. 기존 자료가 있으면 중단한다.

F1~F4에 각각 before.img.zst, deleted.img.zst와 expected.json이 있다. 정답 형식 1에는 변형·시나리오·커널·압축 전 두 이미지의 SHA-256·dumpe2fs 전문이 들어 있다. 파일별 절대 경로, inode, 바이트 수, SHA-256, debugfs stat 원문과 데이터 구간을 저장한다. 구간은 0부터 시작하는 논리·물리 블록 번호와 파일시스템 블록 단위 길이다.

현재 트리 게이트는 삭제 전 모든 일반 파일을 현행 debugfs stat·testb 및 보관한 내용 해시와 대조한다. 추가 시험은 비대화형 sudo가 있는 환경에서 `cargo build && scripts/test_live_maps.sh`로 실행한다. F1·F4의 임시 사본에서 구멍, 미기록 extent, 외부 extent 리프, ext3 이중 간접 블록을 만들어 별도로 기록한 파일 해시와 비교한다.

4단계는 기존 S1 전체와 tests/fixtures/recovery의 S4 비정상 종료 4종·S6 디렉터리 삭제 4종·F1/S8 재사용 1종을 시험한다. 해당 디렉터리가 없는 사본에서 scripts/make_recovery_fixtures.sh로 생성한다. 일반 권한 시험은 모든 출력 해시·mtime·SQLite 근거·손상 바이트 구간을 대조한다. 오래된 홈 비트맵을 넣는 시험은 활성 저널 리플레이가 있어야 통과한다.

새 디스크 출력은 `cargo test --locked --test export`로 자동 크기 산정, 삭제 전 기록과의 대조, 도움말을 검사한다. 읽기 검증 단위 시험은 이미지 한 바이트를 바꾼 뒤 종료 코드 1을 확인한다. 일반 사용자로 `cargo build && scripts/test_export_loop.sh`를 실행하면 비대화형 sudo로 일회용 이미지와 루프에서만 블록 쓰기를 시험한다. 거부 조건과 원본 해시를 검사하고 복구 장치를 읽기 전용으로 마운트해 해시를 대조한 뒤 연결을 해제한다.

3차 출력 검토의 단위 시험은 `scripts/test_unit_devices.sh`로 실행한다. 시스템 호출을 추적해 자식 프로세스까지 호스트 블록 장치 경로를 조회하는지 확인한다. 루프 출력 시험도 strace를 사용한다. 같은 출력 장치에서 쓰기 동기화와 BLKFLSBUF가 성공한 후 읽기 전용으로 여는 순서를 검사한다. 복구 신뢰도 시험은 디렉터리·이미지·전용 루프 출력에서 읽은 복구 목록을 비교한다.

## 5단계 고정 이미지

`cargo test --test stage5`는 관리자 권한 없이 언마운트된 이미지에서 스캔·복구하고 원본 해시를 전후 대조한다. S2는 삭제 전 배열과 새 파일의 실제 블록 구간을 대조한다. S3는 시각을 57,600번 갱신해 옛 저널을 밀어낸다. S7은 두 파일에 번갈아 쓰고 삭제 전 길이·배치·해시를 따로 기록한다. ext3 간접 블록, 저널 또는 빈 영역에만 남은 리프, 미초기화 블록 그룹도 별도 사본으로 검사한다. 시험용 원본을 한 번 만드는 스크립트는 `scripts/make_stage5_fixtures.sh`다.

### 단계 6

`cargo test --locked --test stage6 -- --nocapture`로 시험한다. S3는 원래 9개 파일과 복구 파일의 해시를 먼저 대조한 뒤 이름 정확도를 측정한다. S5는 살아 있는 파일의 새 내용과 복구한 이전 판의 원래 경로·해시를 각각 대조한다. 저장된 이미지를 쓰는 시험은 루트 권한이 필요 없다. 새 S5 이미지는 해당 픽스처 디렉터리가 없는 작업 사본에서 `scripts/make_stage6_fixture.sh`로 만든다. 보조 흔적 시험은 별도의 일반 파일 이미지에서 파이썬으로 계산한 정답과 비교한다.

## 7단계

`cargo build --release --locked` 후 `python3 tests/stage7_acceptance.py target/release/necrofs`로 S1~S8 이미지 17개를 시험한다. 출력 파일을 다시 읽어 성공 표시가 있는 모든 파일의 원래 경로와 해시를 대조한다. `python3 tests/stage7_performance.py target/release/necrofs`는 10 GiB 스파스 ext4 이미지를 만들고 시험 코드를 생성·삭제한 뒤 새 카탈로그로 스캔한다. 300초 측정 구간은 스캔 자체의 원본 해시 계산과 카탈로그 저장을 포함한다. 이미지 준비와 별도 전후 해시 계산은 구간 밖이다. 두 시험 모두 언마운트한 일반 파일을 사용한다.

7단계 cargo 통합 시험은 고정 이미지 17개를 복구하고 strace로 기록한 디렉터리 파일을 다시 읽는지 확인한다. 블록 쓰기 확인 시험은 일반 이미지 경로로 장치 접근 전의 거부를 검사한다. 성능 시험에 `--dense`를 붙이면 10 GiB 전체를 채운 뒤 파일시스템을 만든다. 두 성능 시험 모두 스캔 프로세스의 가상 메모리를 512 MiB로 제한한다.

마운트 없이 블록 출력을 검사하려면 `scripts/test_export_loop.sh "$PWD/target/release/necrofs" --unmounted-only`를 실행한다. 전용 loop에서 확인 경로 누락·불일치, 자동 모드 승인, 원본과 겹침, 용량 부족을 거부하는지 검사한다. 사람 모드의 성공 경로에서는 기록한 데이터를 다시 읽는다.

## 단계 8

`cargo test --locked --test stage8`로 이름 복구를 검사한다. 두 판을 비교할 때는 `2c80c32`에서 빌드한 실행 파일을 `python3 tests/stage8_names.py target/release/necrofs --baseline 기존판경로`에 넘긴다. 두 실행 파일은 같은 읽기 전용 이미지와 각각 빈 출력 폴더·별도 카탈로그를 쓴다. 시험은 출력 바이트의 해시가 맞는 파일끼리 이름을 비교하고, 성공 표시마다 원래 경로와 해시를 확인한다. 원본 해시도 전후 대조한다. 커널이 삭제한 고정 S3는 그대로 쓴다. 대량 삭제·번호가 붙은 이웃·통째 삭제는 복사본에서 debugfs로 단서를 남긴 조건 실험이다. F3 사본에서는 저널에 기록된 디렉터리 항목 한 개를 앞 항목의 길이에 포함시켜 이름 잔여만 남긴다.

F1은 리눅스에서 실제 rm으로 삭제한 고정 이미지다. 파일 9개의 삭제 시각, 크기 0, 빈 블록 목록을 확인하고 원래 경로와 출력 해시를 대조한다. 별도의 이미지에서는 파일 번호 재사용과 재삭제, 이름 단서의 충돌, 같은 추정 이름을 가진 두 파일의 출력을 검사한다. 손상된 64 KiB 디렉터리 블록은 단위 시험에서 검사한다.

## 디스크 전체와 다른 운영체제

`cargo test --locked --test portable`은 Linux, macOS, Windows에서 그대로 돌며 Python, zstd, e2fsprogs가 필요 없다. 저장된 시험 자료를 Rust 해제기로 풀고, 메모리에서 디스크 전체 이미지(GPT, 논리 파티션이 있는 MBR, 표가 사라진 디스크, 앞 1 MiB를 잃어 백업 슈퍼블록으로 읽는 파일시스템)를 만들어, 빈 PATH로 실제 실행 파일을 돌리고, 복구한 모든 파일을 삭제 전에 기록한 SHA-256과 비교한다. Linux에서는 시험 하나가 /proc/filesystems에 Ext가 없고 커널 모듈이 없고 /usr/sbin이 빈 격리된 마운트 이름공간에서도 같은 흐름을 돌리고, 그때 이미지 출력이 없는 도구의 이름을 대는지 확인한다. 이름공간을 만들 수 없으면 시스템 호출을 추적한다. 둘 다 안 되면 아무것도 확인하지 못한 것이므로 실패한다.

`cargo test --locked --bin necrofs disk::`는 한 바이트씩 만든 이미지로 표와 슈퍼블록 해석기를 시험하며, 정해진 순서의 손상 1,500회를 포함한다. 장치 이름과 사용 중 판단은 운영체제별로 꾸며 낸 자료로 시험한다: Linux는 sysfs와 마운트 표, macOS는 레지스트리와 마운트 기록, Windows는 드라이버와 볼륨의 응답. macOS와 Windows의 규칙은 시스템 호출이 필요 없어서(`safety/platform/macos/rules.rs`, `windows/rules.rs`) 그 시험은 어느 운영체제에서든, Linux 개발 기계에서도 `cargo test --bin necrofs`로 돈다. 진짜 자료를 모으는 호출은 macOS와 Windows에서만 돈다.

`cargo test --locked --bin necrofs recover::`는 전체 검사를 블록 그룹 경계에서 끊었다가 이어 가고, 끝나지 않은 검사 밑의 디스크를 바꿔 보고, 고정 이미지의 블록 100개를 뒤집는다. 이 시험들은 Rust 해제기로 고정 이미지를 풀며 세 운영체제에서 모두 돈다. `recover::tests::mounted`의 시험과 doctor 시험은 Linux 마운트 표를 꾸며 내므로 Linux에서만 돈다. `tests/scan_modes.py`(Linux, Python)는 디스크 전체 이미지의 구간을 파티션 이미지와 비교하고, 모든 읽기가 고른 바이트 안에 머무는지 추적하며, 검사를 강제로 끝냈다가 이어 간다.

`.github/workflows/portable.yml`은 ubuntu-latest, macos-latest, windows-latest에서 빌드, 시험, 휴대용 흐름을 돌린 뒤, 그 자리에서 만든 가상 디스크(Windows는 VHD, macOS는 `hdiutil`로 붙인 이미지, Linux는 읽기 전용 루프 장치)를 붙여 실제 장치 경로로 복구하고, 해시와 가상 디스크의 전후를 비교한다. 파티션 표도 첫 슈퍼블록도 없는 디스크로 같은 일을 한다. 다른 단계는 검사 도중 디스크를 떼어 종료 코드 23을 기대하고, 다시 붙여 다시 검사한 뒤, 검사가 진행을 남기기 시작한 다음에 한 번 더 떼고 다음 실행이 거기서 이어 가는지 본다. macOS와 Windows에서는 `doctor`가 그 기계의 시스템 디스크를 쓰이는 중이라고 판단해야 하며, 그 디스크의 바이트는 읽지 않는다. macOS에서는 가상 터미널로 화면도 움직여 본다. 장치 스크립트는 `NECROFS_DEVICE_TEST=throwaway-machine`이 없으면 실행을 거부한다. Mac에서 손으로 하는 짧은 확인은 `sh scripts/mac_check.sh`다. 거기서 통과한 것은 docs/PLATFORMS.ko.md에 표시했다. 무엇을 어디서 실행했는지는 docs/PLATFORMS.ko.md의 표에 있다.

## 두 칸 화면

`cargo test --bin necrofs tui`는 터미널 없이 모든 화면을 그리고 키와 마우스를 넣어 보므로 리눅스·맥·윈도에서 돈다. 주요 화면을 `src/tui/snapshots`에 글로 남기고, 어느 언어에서나 80×24에서 잘리는 글이 없는지, 시스템 언어의 경우마다 맞게 켜지는지 확인한다. `cargo test --test tui`는 가상 터미널로 실제 실행 파일을 띄워(유닉스만) 전체 디스크 이미지에서 복구한 파일의 해시까지 대조한다. 고정 이미지로 MBR·GPT 디스크를 바이트 단위로 만들고, 표를 지우고, 검사를 멈추고, 신호를 보내고, 비정상 종료를 일으킨다. 장치는 열지 않는다. `NECROFS_SHOTS`에 폴더를 주면 화면을 글과 색으로 남긴다.

## FAT와 exFAT

FAT·exFAT 그림 파일은 모두 코드가 fatgen103과 exFAT 규격대로 한 바이트씩 만든다(`tests/common/fat.rs`). mkfs, mount, 루프 장치, sudo, 진짜 장치는 쓰지 않는다. 같은 만드는 코드를 단위 시험과 프로그램 시험이 함께 쓴다.

`cargo test --bin necrofs fs_fat::`(19개)은 클러스터 수에 따른 종류 판별, FAT12·FAT16·FAT32의 긴 이름·짧은 이름 지운 파일, 연결을 따라 읽는 조각난 살아 있는 파일, 가정한 클러스터를 지금 살아 있는 파일이 가진 지운 파일(PARTIAL, 그 파일 이름을 적음), 두 번째 FAT로 고친 첫 번째 FAT, 고리와 범위 밖 연결, 서로를 가리키는 폴더, 지운 폴더 안의 파일과 클러스터가 다시 쓰인 지운 폴더, FAT32 예비 부트 섹터, exFAT NoFatChain 파일, 남아 있는 exFAT 연결, 다시 쓰인 exFAT 클러스터, exFAT 예비 부트 영역, 망가진 항목 묶음, 그리고 체크섬·시각 공식을 규격과 대조한다. `random_damage_never_panics_or_hangs`는 FAT12, FAT16, FAT32, exFAT 그림 파일의 바이트와 섹터를 무작위로 망가뜨려(490개) 끝까지 읽는다. `hostile_tables_are_bounded`는 FAT32 볼륨의 모든 클러스터를 하나의 고리로 잇는다. 각각 따로 실행되며 60초가 넘으면 실패한다.

`cargo test --test fat`은 PATH를 비운 채 실제 프로그램을 돌린다. exFAT 파티션이 있는 MBR 디스크를 `devices`로 나열하고, 살아 있는 파일 목록과 함께 살피고, 빠른 검사와 전체 검사를 하고, `engine:directory`로 거르고, 꺼내서 바이트 단위로 비교하고, `journal`이 NO_JOURNAL로 답하는지와 `plan`에 timeline 단계가 없는지 본다. 그림 파일은 바뀌지 않는다. FAT32와 FAT16 그림 파일도 같은 식으로 검사하고 꺼낸다. `cargo test --bin necrofs tui::tests::an_exfat`은 화면이 쓰는 문으로 exFAT 볼륨을 열고, 검사하고, 미리 보고, 영어와 한국어로 설명한다.

하지 않은 것: Windows, macOS, 카메라, mkfs.fat, mkexfatfs가 만든 볼륨. 그 도구를 돌리려면 root나 컨테이너가 필요해서 사람에게 남긴다(Ext의 방법은 TESTING 7.2에 있다).

## HFS+, HFSX, APFS

HFS+, HFSX, APFS 그림 파일은 모두 Apple TN1150, Apple File System Reference, Apple BSD-3-Clause LZFSE 공개 규격만 근거로 Rust 코드가 바이트 단위로 만든다(`tests/common/mac.rs`). `mkfs`, `hdiutil`, `newfs_*`, `mount`, `losetup`, `sudo`, 실제 장치는 쓰지 않는다.

- `cargo test --locked --bin necrofs fs_mac::`은 저널이 켜진 HFS+ 복구(`EXACT_EXTENT`·`VERIFIED`), 리소스 포크(`.rsrc`), `HFS+ Private Data/iNode<N>` 하드 링크, Extents Overflow B-tree(조각 10개), 다시 쓰인 블록(`PARTIAL`+`reused_by`), 0으로 채워진 블록(`TRIMMED_SUSPECT`), 대소문자 구분 HFSX와 예비 볼륨 헤더·덮인 저널(`JOURNAL_WRAPPED`), APFS 스냅샷(`SNAPSHOT`)·이전 기록 시점(`CHECKPOINT`)·빈 자리에 남은 B-tree 마디(`MAPPED_ORPHAN`), 복제(`CLONED_EXTENT`), `com.apple.decmpfs` 6종(zlib 3/4, LZVN 7/8, LZFSE 11/12), 비-macOS NFD→NFC 정규화, 암호화된 APFS 거부(`ENCRYPTED_APFS`), 그리고 60초 한도의 무작위 손상 200회를 시험한다.
- `cargo test --locked --test mac`은 PATH를 비운 채 실제 `necrofs` 실행 파일로 `devices --source`, `inspect --live-tree`, `journal`, `timeline`, `scan --quick`, `scan --full`, `filter`(`engine:journal`, `engine:snapshot`, `engine:checkpoint`), `dump`를 돌려 복구된 모든 파일의 SHA-256을 바이트 단위로 맞추고 원본 그림 파일이 바뀌지 않았는지 확인한다.

하지 않은 것: macOS가 직접 만든 볼륨(그리고 `libcompression`으로 압축된 실제 `decmpfs` 파일). 실제 맥에서 만든 이미지로 대조하는 일은 사람에게 남긴다.

## NTFS

모든 NTFS 그림 파일은 공개 온디스크 문서를 바탕으로 코드로 한 바이트씩 만든다(`tests/common/ntfs.rs`). `mkntfs`, `mount`, `losetup`, `sudo`, 실제 장치는 쓰지 않는다.

`cargo test --locked --bin necrofs fs_ntfs::`(10개)는 부트 섹터·BitLocker·가짜 시그니처 구분, 볼륨 끝 예비 부트 섹터 대체, `$MFTMirr` 대체, 부호 있는 runlist·sparse 구간, LZNT1 왕복 압축 해제(반복·비압축·겹침·오류 거부·용량 상한), FILETIME과 USA 픽스업 검증(`FIXUP_MISMATCH`), 조각난 `$MFT`·Win32/DOS 별칭·조각 파일·sparse·LZNT1·ADS·`$ATTRIBUTE_LIST`·`INDX` B+트리·EFS 살아 있는 트리, 지워진 파일(`MFT_RESIDENT`, `$UsnJrnl` V2/V3 보강 `RECORDED_RUN`, 미보강 `HEURISTIC`·`JOURNAL_WRAPPED`, 재사용 `PARTIAL`·`reused_by`, `TRIMMED_SUSPECT`), 그리고 `random_corruption_fuzz_never_panics_or_hangs`(무작위 손상 및 섹터 삭제 300개, 60초 상한)를 확인한다.

`cargo test --locked --test ntfs`(3개)는 PATH를 비운 채 실제 실행 파일로 MBR NTFS(`devices`, `inspect --live-tree`, `journal`, `timeline`, `plan`, `scan --quick`/`--full`, `filter engine:mft`, `dump` 해시 대조 및 원본 불변), 예비 부트 섹터 대체·BitLocker 거부, GPT NTFS 파티션 인식을 확인한다. `cargo test --locked --bin necrofs tui::tests::an_ntfs`는 영어·한국어 화면 경로를 확인한다.

하지 않은 것: Windows나 `mkntfs`가 실제로 포맷한 볼륨 시험.

## 선택 제로필 (`wipe`)

- `cargo test --locked --bin necrofs wipe::`(3개)는 모드 결정(기본 `--dry-run`, 한쪽 확인 옵션만 줬을 때 거부, `--agent` 거부, `--out-image` 충돌 거부), 읽기 전용 마운트까지 포함한 원본 직접 쓰기 거부(`LIVE_SOURCE`, 종료 코드 22), `**/`를 포함한 `O(p * t)` glob 일치를 확인한다.
- `cargo test --locked --test wipe`(7개)는 PATH를 비운 채 실제 `necrofs` 실행 파일로 합성 이미지(`tests/common/{ext,fat,mac,ntfs}.rs`)와 실제 커널이 만든 Ext4 `F1/deleted.img.zst`의 임시 사본을 시험한다(`/dev`, `mount`, `losetup`, `mkfs`, `sudo` 미사용):
  - 안전장치: 기본·명시 `--dry-run`(원본 SHA-256 무변경, 대상·저널 범위와 `SSD_WEAR_LEVELING_CAVEAT`), 한쪽 옵션만 줬을 때 거부, `--agent` NDJSON 거부(`HUMAN_REQUIRED`, 종료 코드 22) 및 `--agent --dry-run` 허용, `--out-image` 기존 파일·원본 별칭 거부.
  - Ext4(`csum_v3`·`csum_v2` 및 실제 커널 `F1/deleted.img.zst` 사본): `--out-image`·원본 직접 소거, 공유 블록 건너뛰기로 `/live.txt` 보존, JBD2 `csum_ok: true` 유지, 다른 삭제 파일 SHA-256 보존, `--clear-journal`(슈퍼블록 `s_start = 0` 재설정, 링 블록 0 초기화).
  - FAT32(VFAT LFN, 디렉터리 중간 연속 삭제 파일) 및 exFAT(`NoFatChain`+FAT 연결, 디렉터리 중간 `SetChecksum`): 클러스터 0 채우기, `scan`에서 대상 소멸, 다른 살아 있는·삭제된 파일 SHA-256 100% 보존.
  - NTFS: 삭제된 resident 파일+ADS, non-resident 파일, 재사용 클러스터 건너뛰기, `$UsnJrnl:$J`·`$LogFile` 마스킹(`FIXUP_MISMATCH` 없음), 다른 살아 있는·삭제된 파일 SHA-256 100% 보존, `--clear-journal`.
  - HFS+(저널 사용): `deleted.txt` 데이터·리소스 포크 블록 0 채우기, `reused.bin`의 공유 블록 16 건너뛰기 및 31번 0 채우기, 저널 `checksum_ok: true` 유지, 살아 있는·다른 삭제 파일(`live.txt`, `frag.bin`, `보고서.txt`) SHA-256 100% 보존, `--clear-journal`.
  - APFS: `APFS_COW_UNSUPPORTED` 정직한 거부 및 원본 SHA-256 무변경.

하지 않은 것: 실제 SSD·NVMe·USB 플래시 물리 셀 소거 검증(FTL 웨어 레벨링 때문에 보장 불가, `SSD_WEAR_LEVELING_CAVEAT`로 고지), 실제 `/dev` 블록 장치, FAT 체인이 이미 지워진 조각난 삭제 파일의 뒤쪽 클러스터 위치 복원.

## 가상 디스크 컨테이너와 이미지 복제

모든 컨테이너·복제 시험은 Rust 코드로 만든 합성 이미지(`tests/common/containers.rs`)와 임시 일반 파일만 사용한다. 실제 `/dev` 장치, `mount`, `losetup`, `sudo`, 외부 가상 머신 도구는 쓰지 않는다.

- `cargo test --locked --bin necrofs -- disk::container image::`: 확장자 없는 VHD(고정/동적), VHDX(고정/동적), QCOW1, QCOW2(v2/v3 deflate·0 클러스터), VMDK(monolithicSparse·streamOptimized·단일 평면 서술 파일), VDI(고정/동적), DMG(raw/zero/zlib/LZFSE) 왕복 검증, 차분·backing·암호화·미지원 코덱·경로 이탈 정직 거부, `QCOW2_DIRTY` 경고, 60초 상한 무작위 손상 퍼징 300회, `image create` 불량 섹터·연결 끊김(`SOURCE_GONE`)·이어받기·구간 병합 단위 시험.
- `cargo test --locked --test containers`: 실제 `necrofs` 실행 파일로 QCOW2 v3·VHD 고정 안의 Ext4, VHD 동적·VDI 동적·VMDK sparse 안의 FAT32, VHDX 동적·VMDK streamOptimized 안의 NTFS MBR, DMG(zlib+LZFSE) 안의 HFS+/APFS에 대해 `devices --source`, `inspect`, `scan`, `dump` SHA-256 일치와 원본 불변을 확인한다.
- `cargo test --locked --test imaging`: `necrofs image create`(`whole_disk`, `partition`, 컨테이너 해제, 이어받기, 동일 저장소 종료 20 거부)와 `necrofs image write`(기본 dry-run, 확인 플래그 누락 종료 22 거부, `--agent` 무조건 `HUMAN_REQUIRED` 종료 22 거부, `SCOPE_MISMATCH` 종료 20 거부, 크기 초과 종료 20 거부, 컨테이너→raw 기록 및 재읽기 SHA-256 검증)를 확인한다.

하지 않은 것: QEMU·Hyper-V·VMware·VirtualBox·`hdiutil`이 직접 만든 실제 컨테이너 파일 시험.

## 살아 있는 파일·삭제 파일 통합 스캔과 지정 파일 빠른 스캔(`--only`)

- `cargo test --locked --test live_and_targeted`는 합성 Ext4, FAT32/exFAT, HFS+, APFS(`decmpfs` 포함), NTFS(LZNT1·ADS 포함) 이미지에서 다음을 검증한다.
  - `scan`이 `LIVE`와 `DELETED` 파일을 함께 반환하고 JSON의 `live_files`/`deleted_files`/`previous_versions` 집계와 CLI 텍스트의 `[LIVE]`/`[DELETED]` 표지를 정확히 낸다.
  - `filter`가 `kind:live`, `kind:deleted`, `state:live`, `engine:live`, `status:LIVE` 조건을 올바르게 거른다.
  - `dump`가 원본을 건드리지 않고 정상 `LIVE` 파일(`files/`, `ok: true`, `status: "LIVE"`)과 `DELETED` 파일을 모두 바이트 단위로 동일하게 추출한다.
  - `scan --only`, `dump --only`, `plan --only`가 `--catalog` 없이 동작하며 `scan_kind: "targeted"`, `source_sha256: null`, `source_hash`·`free_block_sweep`을 담은 `not_examined`를 보고하고, HFS+/APFS 한글 NFC/NFD 이름을 일치시키며, 일치 항목이 없으면 `TARGETED_NO_MATCH` 경고를 낸다.

## 파티션 테이블 편집기 (`necrofs part`·TUI)

모든 파티션 편집기 시험은 임시 폴더의 합성 raw `.img` 파일만 사용한다(실제 `/dev`, `mount`, `losetup`, `mkfs`, `sudo` 미사용).

- `cargo test --locked --test part_editor`(통합 시험 5개):
  - `part init --scheme gpt|mbr`: 기본 dry-run 0바이트 기록, 확인 플래그 누락·불일치 종료 22 거부, `--agent` 쓰기 `HUMAN_REQUIRED`(종료 22) 거부 및 `list`/`--dry-run` 허용, GPT 보호 MBR + 주/백업 CRC32 검증과 `kernel_notified: false` 디스크 전용 안내, MBR 재초기화 시 LBA 1과 마지막 LBA의 옛 GPT 헤더 제거.
  - GPT·MBR 전체 수명 주기(`add`, 겹침 거부, `edit`, 축소 거부, `grow`와 `resize2fs` 안내, `delete`, `necrofs devices --source` 파싱), 쓰기 전 자동 `.nfpart` 백업, `part restore-backup` 바이트 단위 원복, 손상된 백업 체크섬 거부.
  - `part repair`: 손상된 주 GPT 헤더를 백업 GPT로 복구하고, 손상된 백업 GPT 헤더를 주 GPT로 복구.
  - `part recover`: 파티션 표 섹터가 모두 0인 디스크에서 Ext4(`F1/deleted.img.zst`)와 FAT32를 다시 찾아 유효한 GPT를 재구성하고, 곧바로 `devices --source`와 `scan --quick --partition 1`으로 확인.
  - `.qcow2`·`.vhd` 컨테이너에 대한 정직한 `READONLY_CONTAINER` 거부.
- `src/tui/tests.rs`(`partition_editor_stages_undos_discards_and_writes_with_confirmation`): `p`로 열기, `init GPT` 예약 후 `Esc` 버리기 확인(0바이트 기록), `init GPT`·`add`·`delete`·`u` 되돌리기, 영어·한국어 렌더링, 잘못된 확인 문구 거부(0바이트 기록), 정확한 파일 이름 확인 후 기록(유효한 GPT·`.nfpart` 백업·커널 미통지 안내), 직후 `app.disk` 다시 읽기 확인.

## 오프라인 파티션·파일시스템 크기 변경 (`necrofs part resize`·TUI `s`)

- `src/part_resize/tests_{fat,ext,ntfs_hfs}.rs`(단위 시험 24개):
  - **FAT16/FAT32·exFAT**(10개): 뒤쪽 파일·경계 걸친 조각 파일·뒤쪽 하위 디렉터리·불량 클러스터가 섞인 FAT32 루트 재배치, 앞쪽 빈 공간이 흩어진 환경의 exFAT `NoFatChain` -> FAT 연결 변환, 뒤쪽 Allocation Bitmap·Up-case Table 재배치, 비트맵 클러스터 확장, FAT16 65,536섹터 초과 확장, 0바이트 no-op·정직한 거부, Linux 실제 **`/sbin/fsck.vfat -n`**·**`/sbin/fsck.exfat -n`** 종료 0.
  - **Ext2/Ext3/Ext4**(7개): 뒤쪽 그룹 데이터·디렉터리·htree·xattr·extent·간접 블록 재배치, extent `0 -> 1` 분할, 뒤쪽 그룹 inode·하위 디렉터리·하드링크 재배치와 `metadata_csum` CRC32C 재계산, 마지막 부분 그룹 확장·새 그룹 추가(예약 GDT 소비), 실제 커널 생성 `F1`·`F2` 사본, 정직한 0바이트 거부, Linux 실제 **`/sbin/e2fsck -fn`** 종료 0.
  - **NTFS·HFS+/HFSX·APFS**(7개): 뒤쪽 구간·경계 걸친 파일·이름 있는 ADS·`$Bitmap` 재배치·USA 픽스업 재봉인·새 끝 섹터 백업 부트 섹터, HFS+/HFSX Catalog·Extents Overflow B-tree 데이터·리소스 포크·MSB Allocation File·`new_end - 1024` 백업 볼륨 헤더, 확장·no-op·`APFS_RESIZE_UNSUPPORTED` 포함 0바이트 거부.
- `cargo test --locked --test part_resize`(GPT CLI 통합 시험 5개):
  - FAT32 GPT 뒤쪽 축소(`--dry-run`, 원본 SHA-256 보존 `--out-image`, `.nfpart` 백업 포함 직접 축소, `necrofs scan`/`dump` 바이트 단위 SHA-256 일치, `/sbin/fsck.vfat -n` 종료 0) 및 `--size max` 확장(`/sbin/fsck.vfat -n` 종료 0).
  - exFAT GPT 뒤쪽 축소(`NoFatChain` 변환, `/sbin/fsck.exfat -n` 종료 0) 및 `--size max` 확장(`/sbin/fsck.exfat -n` 종료 0).
  - Ext4 GPT(`F2`) 축소(64 MiB -> 32 MiB) 및 확장(32 MiB -> 48 MiB), `inspect --live-tree` SHA-256 일치 및 `/sbin/e2fsck -fn` 종료 0.
  - NTFS·HFS+ GPT 뒤쪽 축소·확장, 백업 부트 섹터·백업 볼륨 헤더 이동 및 `inspect --live-tree` SHA-256 일치.
  - 안전장치와 정직한 거부: 확인 플래그 누락·불일치·`--agent` 쓰기(종료 22, 0바이트), `--agent --dry-run`(종료 0), `OVERLAPPING_PARTITION`, `INSUFFICIENT_SPACE`/`FAT_TYPE_BOUNDARY`, `DIRTY_FILESYSTEM`, `APFS_RESIZE_UNSUPPORTED`, `READONLY_CONTAINER`(종료 20, 0바이트).
- `src/tui/tests.rs`(`partition_editor_resizes_ext4_partition_with_confirmation`): Ext4 `F2`를 담은 GPT `.img`를 열어 `p` -> `s`로 64 MiB -> 32 MiB 축소 예약(`↔ RESIZE`), 정확한 파일 이름 입력 확인 후 기록, `.nfpart` 백업·GPT 길이 32 MiB·슈퍼블록 32 MiB·생존 파일 SHA-256 100% 일치 확인.

## 무결성 검사기·안전 오프라인 복구 (`necrofs check`)

- `cargo test --locked --test check_fsck`: GPT/MBR(주·백업 CRC32 손상), Ext2/3/4(슈퍼블록·그룹 기술자 손상, 고아 비트맵, 더러운 저널, 교차 연결 블록), FAT12/16/32·exFAT(FAT1/FAT2 불일치, FSInfo 오차, 백업 부트 섹터), NTFS(백업 부트 섹터, `$Bitmap`, 더러운 `$LogFile`), HFS+/HFSX(예비 볼륨 헤더, 할당 비트맵), APFS(읽기 전용 Fletcher-64 검증 + `APFS_REPAIR_UNSUPPORTED` 정직한 거부)를 검사하고, `--repair` 안전 관문(`--dry-run`, `--out-image`, 확인 플래그, `--agent` 종료 22, `READONLY_CONTAINER` 종료 20), Linux 실제 `/sbin/e2fsck -fn`·`/sbin/fsck.vfat -n`·`/sbin/fsck.exfat -n` 확인, 읽기 전용 컨테이너 검사를 검증한다.

## 마운트 없는 파일시스템 쓰기 (`necrofs fs`·TUI `P`)

- `cargo test --locked --test fs_write`: FAT16, FAT32, exFAT, Ext2/3/4에서 `fs put`·`mkdir`·`rm`(`--dry-run`, `--out-image`, 원본 직접 쓰기 이중 확인, 덮어쓰기, 비어 있지 않은 폴더 거부, `FS_WRITE_UNSUPPORTED`·`DIRTY_FILESYSTEM`·`READONLY_CONTAINER` 거부, `--agent` 종료 22)을 검증하고 `necrofs scan`/`dump` SHA-256 및 Linux 실제 `/sbin/fsck.vfat -n`·`/sbin/fsck.exfat -n`·`/sbin/e2fsck -fn`으로 재확인한다.
- `src/tui/tests.rs`: `Place::Files` `P` 호스트 파일 복사 대화상자, 확인 절차, 목록 갱신을 검증한다.

## 프로 포렌식·이상 징후·bodyfile·스트리밍 압축

- `cargo test --locked --test forensics_and_compress`: 단일 순회 SHA-256/SHA-1/MD5, `--hashset`(`HASHSET_MATCH`)·`--exclude-hashset`, MACB·`atime` 필터(`created`, `mtime`, `ctime`, `atime`), 이상 징후 플래그(`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`), `mime:` glob, 스트리밍 `--grep`/`--grep-ignore-case`, `timeline --format bodyfile`(Sleuth Kit 11필드 `mactime`)·CSV·text, `dump --archive`(`.tar.zst`, `.tar.gz`, `.tar`, `manifest.json`·`recovery.log`·`SHA256SUMS` 포함), `image create --compress zst|gzip [--split ...]`(이중 SHA-256, 분할 재조립, 압축·분할 `image write` 거부)를 검증한다.

## 포렌식 디스크 컨테이너: E01·AFF4

- `cargo test --locked --test forensic_containers`: GPT Ext4+FAT32+NTFS 이미지에서 단일·다중 분할 E01/EWF v1(`--segment-size`/`--split` 별칭, 누락 세그먼트 거부, 심볼릭 링크 거부, `EWF_V2_UNSUPPORTED`)과 AFF4 v1.0 ZIP64(`stored`, `deflate`, `snappy`, `lz4`, `aff4:Map` 희소·0 매핑, 일반 ZIP 비오인, `AFF4_ENCRYPTED`) 왕복을 검증하고 `devices --source` `container_info`, `inspect`, `scan`, `dump` SHA-256 일치, 쓰기 명령의 `READONLY_CONTAINER` 거부를 확인한다.

## v0.8.0 추가 검증 (XFS, Btrfs, F2FS, 라이브러리 크레이트, S.M.A.R.T., 스마트 복제)

- `cargo test --locked --test xfs`: 합성 XFS v4·v5 CRC32C 이미지(`devices`, `inspect --live-tree`, `journal`, `timeline`, `scan`/`dump`, 지정 `--only`, 읽기 전용 `check`, `XFS_REPAIR_UNSUPPORTED`).
- `cargo test --locked --test btrfs`: 합성 단일 장치 Btrfs 이미지(슈퍼블록 사본, 청크 매핑, 스냅샷, 고아 리프, 인라인/zlib/LZO/zstd extent, RAID·누락 장치·체크섬 경고, `BTRFS_REPAIR_UNSUPPORTED`).
- `cargo test --locked --test f2fs`: 합성 F2FS 이미지(이중 체크포인트, NAT/SIT, 인라인/직접/간접 배치, 고아 스캔, `fscrypt` 경고, 지정 `--only`, `F2FS_REPAIR_UNSUPPORTED`).
- `cargo check --locked --no-default-features --lib`, `cargo clippy --locked --no-default-features --lib -- -D warnings`, `cargo test --locked --doc`, `cargo test --locked --test lib_api`: 공개 Rust 라이브러리 크레이트 API(`disk`, `scan`, `extract`, `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `BlockReader`) 검증.
- `cargo test --locked --test smart`: `--from-dump` 기반 합성 NVMe 2.0·ATA/ACS-4 S.M.A.R.T. 덤프, `CRITICAL_IMAGING_RECOMMENDED`, 체크섬 경고, 일반 파일 `NOT_A_PHYSICAL_DISK` 검증(`/dev` 미접근).
- `cargo test --locked --test smart_clone`: `image create --used-only`와 `necrofs clone`(`--smart`, 예비 GPT 재배치, `--auto-expand`, 스테이징 `--auto-shrink`, `--new-uuids`, 재읽기 검증, `EXT4_BG_BLOCK_UNINIT`, 이중 플래그 및 `--agent` 종료 22 안전 관문).

## v0.9.0 추가 검증 (비교, 암호화 해제·볼륨 관리자, 원격·아티팩트, NTFS/HFS+ 쓰기, TUI, FFI)

- `cargo test --locked --test diff`(4건): 파일시스템·컨테이너 간 읽기 전용 두 이미지 비교(`created`, `deleted`, `modified`, `renamed`, `ransomware_suspect`, `--blocks` 병합 구간).
- `cargo test --locked --test unlock_volmgr`(11건): FIPS/RFC 암호 벡터(AES-128/256, AES-XTS, AES-CCM, HMAC/PBKDF2, BLAKE2b/Argon2id, AF 분할), LVM2 linear/striped, mdadm RAID0/1/5(정상·저하), LUKS1/2, BitLocker 48자리 복구 암호, `UNLOCK_FAILED` 비밀값 비노출 검증.
- `cargo test --locked --test remote_and_artifacts`(3건): 루프백 HTTP/HTTPS 바이트 범위 `BlockReader`(LRU 캐시, 컨테이너 자동 인식, `REMOTE_SOURCE_READONLY`), `image create --out -` 표준 출력 스트리밍, `artifacts`(SQLite 삭제 행, `.lnk`, `.pf`, `.evtx`, `regf`, `Zone.Identifier`, `com.apple.quarantine`).
- `cargo test --locked --test fs_write_ntfs_hfs`(4건): NTFS(`/usr/bin/ntfsfix -n` 종료 0) 및 HFS+/HFSX(NFD 분할·`--out-image` 포함) 마운트 없는 `fs put/mkdir/rm`, 0바이트 쓰기 거부(`FS_WRITE_UNSUPPORTED`, `BITLOCKER_ENCRYPTED`).
- `cargo test --locked --lib tui::` 및 `cargo test --locked --test tui`(통합 7건): S.M.A.R.T. `h`, 검사/복구 `k`/`R`, 이미징/복제 마법사 `g`, 포렌식 열 `i`, `F4` 플래그/MACB 필터, 영문·한국어 스냅샷 및 번역 대등성(`0.9.0`).
- `cargo test --locked -p necrofs-ffi`(Rust 하니스 9건: `abi.rs` 7건, `libnecrofs_ffi.a`와 링크한 C99 스모크 `c_smoke.rs` 1건, `python/tests/test_necrofs.py` 12건을 실행하는 `python.rs` 1건).

## 견고성 퍼징 (외부 크레이트 없는 변형 하니스)

`tests/fuzz_all.rs`(`src/fuzzing.rs`의 `#[doc(hidden)] pub mod fuzzing` 사용)는 추가 외부 크레이트 없이 43개 대상에 대해 결정적 변형 퍼징을 수행한다.

- **파일시스템(15개):** `ext4`, `ext3`, `ext2`, `fat12`, `fat16`, `fat32`, `exfat`, `ntfs`, `hfsplus`, `hfsx`, `apfs`, `xfs-v5`, `xfs-v4`, `btrfs`, `f2fs`.
- **파티션 표(2개):** `gpt`, `mbr-ebr`.
- **가상·포렌식 컨테이너(12개):** `vhd-fixed`, `vhd-dynamic`, `vhdx`, `qcow1`, `qcow2`, `vmdk-sparse`, `vmdk-stream`, `vdi`, `dmg`, `e01`, `aff4`, `aff4-map`.
- **직접 디코더(14개):** `smart-nvme`, `smart-ata`, `lzfse`, `lzfse-v1`, `lzfse-v2`, `lzvn`, `lznt1`, `lzo1x`, `btrfs-lzo`, `snappy`, `lz4`, `f2fs-lz4-cluster`, `turtle`, `zip64-extra`.

각 사례는 `catch_unwind` 안에서 사례별 시간 제한(`NECROFS_FUZZ_CASE_SECS`, 기본 60초)과 스레드별 메모리 할당 감사(`SOFT_ALLOC_CAP = 256 MiB`, `HARD_ALLOC_CAP = 2 GiB`) 아래 실행된다. 기본값 `NECROFS_FUZZ_ITERS=4`(이미지당 5회, 디코더당 101회)는 CI에서 60초 미만으로 끝난다. 로컬 심화 검사에서는 수정 후 디코더 14종 각 10,001회(총 140,014회)와 볼륨·컨테이너·파티션 표 29종 두 개 시드 각 402~502회를 돌려 모두 0건을 확인했다.

### 발견 및 수정한 결함 (`regressions_do_not_panic_hang_or_overallocate`)

1. **AFF4 Turtle UTF-8 이스케이프 패닉(`src/disk/container/aff4.rs`):** `read_turtle_string`에서 다바이트 UTF-8 문자를 백슬래시로 이스케이프할 때 `ch.len_utf8()` 대신 1바이트만 전진해 문자 경계 패닉이 발생하던 문제를 수정했다.
2. **HFS+ B-tree 포크 과도 할당(`src/fs_mac/hfs/btree.rs`):** `ForkReader::read_at`이 매핑된 extent 범위를 검사하기 전에 디스크의 `logical_size`만으로 `Vec::with_capacity(len)`을 예약하던 문제를 수정하고 초기 예약을 `MAX_FILE_READ_CHUNK`로 제한했다.
3. **FAT/exFAT 선행 테이블 할당(`src/fs_fat/table.rs`, 할당 감사):** `Table::read`가 사용 가능한 FAT 사본이 `media.len()` 안에 있는지 확인하기 전에 클러스터 테이블 전체를 먼저 할당하던 문제를 수정하고 클러스터 수를 원본 길이 기준으로 제한했다.
4. **XFS 비현실적 파일 크기 정지(`src/fs_xfs/volume.rs`, `xfs-v5` case 1):** 손상된 빅엔디안 `di_size`(1 MiB 이미지에서 4 GiB) 때문에 `live_sha256`·`stream_extents`가 수십억 개 빈 블록을 해시하며 멈추고 매 블록마다 버퍼를 할당하며 `startoff + blockcount` 오버플로 위험도 있었다. `media.len() * 2`(최소 16 MiB) 상한, 0 버퍼 재사용, 빈 구간 건너뛰기, `PARTIAL`/`IMPLAUSIBLE_FILE_SIZE` 표시를 적용했다.
5. **LZFSE `bvx1`/`bvx2` 매치 개수 정지(`src/fs_mac/apfs/decmpfs.rs`, `lzfse-v1` case 7023/8740/9053):** 0비트·0길이 FSE 표와 거대한 `n_matches` 조합에서 `decode_lzfse_payload`가 입력을 소비하지 않고 무한에 가깝게 돌던 문제를 `n_matches > n_raw + 4` 거부로 막았다.
6. **NTFS 비현실적 파일 크기·런 길이 정지(`src/fs_ntfs/volume.rs`, `src/fs_ntfs/runs.rs`, `ntfs` case 199):** 손상된 `$DATA` `data_size`(작은 이미지에서 817 PiB)로 0을 계속 해시하며 멈추던 문제를 제한했고, `to_ext_runs`·`slice_by_unit`에도 악성 런 길이 상한(`MAX_PIECES_PER_RUN`, `max_vcn`)을 두었다.
7. **F2FS·Btrfs 비현실적 파일 크기 정지(`src/fs_f2fs/volume.rs`, `src/fs_btrfs/volume.rs`, `f2fs` case 9):** 손상된 `i_size`(26 MiB F2FS 이미지에서 281 TiB)로 `stream_plan`이 멈추던 문제를 수정하고, Btrfs에도 같은 `media.len() * 2`(최소 16 MiB) 상한과 `IMPLAUSIBLE_FILE_SIZE` 표시를 적용했다.

하지 않은 것: 실제 블록 장치(`/dev/*`), 실제 운영체제 시스템 디스크 거부 동작, 마운트된 실제 블록 장치 파티션 거부 동작, `mkfs.xfs`/`mkfs.btrfs`/`mkfs.f2fs`/EnCase/FTK Imager/`aff4imager`/QEMU/Hyper-V/VMware/VirtualBox/`hdiutil`이 직접 만든 이미지 시험, Windows/macOS 네이티브 `chkdsk`/`fsck_hfs` 검증.
