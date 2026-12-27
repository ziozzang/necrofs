# 진행 기록

## 0단계 계획

범위는 시험 이미지 생성기, 정답 형식, 일반 권한 검증이다. SPEC 4~6장, TESTING 7.1~7.6, ONDISK를 따른다.
게이트는 실제 커널에서 만든 F1~F4의 S1 이미지 커밋과 미구현 기능에서의 하네스 실패다.
1. 삭제 전후 이미지 4쌍을 요구하는 시험을 먼저 실행한다.
2. 전용 작업 경로에서 64 MiB 이미지와 삭제 전 블록 목록·해시를 만든다.
3. 읽기 전용 사본에서 해시를 확인하고 inspect를 dumpe2fs와 비교한다.
4. 미구현 실패, 뒷정리 및 압축 크기를 기록한다.

### 0단계 통과

변형마다 파일 9개를 만들고 언마운트 뒤 debugfs로 읽어 해시·배치를 기록했다. 재마운트해 커널로 삭제했다. 0444 이미지 8개의 해시가 시험 전후 모두 같았고 zstd 파일 합계는 58,501바이트였다. F1/F2는 V3 저널 체크섬, F3/F4는 체크섬 없는 저널이다. 커널 6.12.113+deb13-amd64, dumpe2fs 1.47.2. 마운트와 루프 연결을 모두 해제했다.

```text
cargo test (생성 전): FileNotFoundError: .../F1/expected.json
scripts/make_fixtures.sh: 140K .../tests/fixtures/images
cargo fmt --check: 종료 0, 출력 없음
cargo clippy --all-targets -- -D warnings: Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.15s
cargo test: F4/deleted: inspect is not implemented
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.79s
```

마지막 실패는 0단계 게이트의 요구 사항이다. 네 쌍 모두에서 같은 미구현 결과를 확인했다.

## 1단계 계획

범위는 오류, CLI, 안전 계층, inspect다. SPEC 4.1~4.2·6.1과 ONDISK 기하·배치 표를 따른다.
게이트는 7.6 통과 및 F1~F4에서 inspect JSON과 dumpe2fs -h 일치다.
1. 0단계 대조 시험을 유지하고 출력 별칭·마운트 루프 거부 시험의 실패를 확인한다.
2. 원본·출력의 신원을 판정하고 읽기 전용 BlockReader로 범위를 검사해 읽는다.
3. 기하 정보, 기능, 마운트, discard, 미지원 신호를 보고한다.
4. L0~L2와 수동 L3, 서식·린트 결과를 남긴다.

### 1단계 통과

구현 전 일반 안전 시험은 FileNotFoundError, 루프 시험은 실행 파일이 없어 기대 20, 실제 1로 실패했다. 구현 뒤 삭제 전후 8개 모두 기하·기능이 dumpe2fs와 일치했고 해시가 유지됐다. 별칭·SQLite 부속 경로 및 실제 루프 시험이 통과했다. strace에서 이미지의 O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK 열기를 확인했다. 시험에는 실제 장치를 쓰지 않았다.

| | 블록 바이트 | 그룹 수 | 디스크립터 바이트 |
|---|---:|---:|---:|
| F1 | 4096 | 1 | 64 |
| F2 | 1024 | 8 | 64 |
| F3 | 4096 | 1 | 32 |
| F4 | 4096 | 1 | 32 |

```text
cargo fmt --check (exit 0, no output)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.13s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
```

## 2단계 계획

범위는 슈퍼블록, 그룹 테이블, inode, 디렉터리 엔트리, 할당 비트맵과 현재 트리다. SPEC 4.2·5·6.2와 ONDISK ext·inode 표를 따른다.
게이트는 before.img 모든 파일의 경로·블록 배치가 debugfs stat과 일치하고 그 블록에서 읽은 파일 해시가 일치하는 것이다.
1. 현재 트리 검사 옵션에 독립 비교 시험을 작성해 구현 전 실패를 확인한다.
2. 그룹·비트맵, extent 트리, ext3 간접 블록을 범위·순환 검사와 함께 읽는다.
3. 현재 디렉터리를 따라가 데이터와 구멍의 SHA-256, 메타데이터·할당 상태를 낸다.
4. debugfs와 고정 정답을 모두 비교하고 원본 불변 및 안전성 검사를 반복한다.

### 2단계 통과

이미지 네 개의 삭제 전 일반 파일 36개 전부에서 경로, inode 번호, 배치, 할당, 시각, 크기와 내용 해시가 debugfs 및 정답과 일치했다. 읽기 전용 이미지 자체 해시도 그대로였다. 추가 임시 L3 이미지에서 빈 구간·미기록 구간·깊이 1 extent·이중 간접 블록의 파일 해시도 일치했다. 0단계 이후 고정 이미지와 정답은 변경하지 않았다. 결정 D01~D06 및 디스크 구조 근거를 따로 기록했다. 삭제 전 저널 복원은 3단계다.

```text
cargo test --test live_tree (before implementation): unexpected argument '--live-tree' found
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:     Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.27s
cargo test: test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.49s
F1: 9 paths, maps, allocation, timestamps and SHA-256 match.
F2: 9 paths, maps, allocation, timestamps and SHA-256 match.
F3: 9 paths, maps, allocation, timestamps and SHA-256 match.
F4: 9 paths, maps, allocation, timestamps and SHA-256 match.
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F1 (ETB0) sparse and large file hashes match
F4 (DIND) sparse and large file hashes match
```

## 3단계 계획

S1 F1~F4 삭제 전 블록 지도·크기·이름을 전부 대조한다(명세 6.2~6.3).
체크섬과 합성 태그·끝 접힘·이스케이프·커밋 누락·손상 사본을 시험한다.
구현 전 명령 실패를 확인하고 저널 전체와 inode·디렉터리 이력을 읽은 뒤 전체 검사를 실행한다.

3단계 통과. 36개 파일의 경로·크기·삭제 전 블록 지도가 정답과 일치했고 V3 태그 체크섬 40개가 전부 맞았다. 합성 링 15개를 통과했다. 형식과 신뢰 기준은 D07~D08에 기록했다.

```text
cargo test --test journal (red): error: unrecognized subcommand 'journal'
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2.91s
cargo test:
F1: 9 historical files, 18 journal copies checked.
F2: 9 historical files, 22 journal copies checked.
F3: 9 historical files, 16 journal copies checked.
F4: 9 historical files, 16 journal copies checked.
Synthetic rings: five tag layouts, wrap, escape, missing commit and checksum mismatch.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.98s
```

## 4단계 계획

S1·S4·S6·S8에서 거짓 성공이 없는지 검증한다(명세 5, 6.2, 6.8~6.9).
격리한 이미지에서 비정상 종료·디렉터리 삭제·inode 재사용 자료를 만든다.
카탈로그·덤프 시험의 실패를 확인한 뒤 읽기 전용 리플레이와 블록 생존 검사를 구현한다.
파일 해시·시각·출력 안전성·원본 불변을 대조한다.

4단계 통과. F1~F4 각각 S1·S4·S6의 파일 9개씩, F1/S8에서 과거 파일 9개의 경로·SHA-256·수정 시각이 모두 맞았다. 재사용된 inode의 새 세대는 제외했다. 13개 이미지·117개 파일에서 거짓 성공은 0건이었고 원본 해시는 그대로였다. S4는 각 이미지에서 7블록을 재생했다. 손상 후보 3개는 모두 ok=false로 분리됐다. 오래된 비트맵 시험은 두 비트맵과 짝이 맞는 디스크립터도 함께 복원해 debugfs가 체크섬을 확인한 뒤 원래 위치와 재생된 상태를 비교하도록 구성했다.

추가 압축 이미지 9개의 합은 68,045바이트, 기존 0단계 포함 총 126,546바이트다. sudo로 별도 생성한 새 S1 F1~F4에서도 36개 전부 복원했다. 저장소 밖 2 KiB ext4 이미지의 한글 파일명과 17,066바이트 내용도 맞았다. strace에서 원본은 O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC로만 열렸다. 이 작업이 사용한 마운트와 루프는 모두 해제했다. 카탈로그 식별·확신도·시나리오 결정은 D09~D11에 있다. 카빙·fast_commit 재생·전체 체크포인트 재개·성능·퍼징은 후속 범위다.

```text
cargo test --test recovery (red): error: unrecognized subcommand 'scan'
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.44s
cargo test:
Damaged, zeroed and wrong-header files: zero ok; EOF damage range, filters, catalog mismatch and source alias checked.
Dirty home bitmap marks a deleted block in use; committed overlay verifies all nine files.
F1/S1: 9 names, hashes and mtimes match, zero false successes.
F1/S4: 9 names, hashes and mtimes match, zero false successes.
F1/S6: 9 names, hashes and mtimes match, zero false successes.
F2/S1: 9 names, hashes and mtimes match, zero false successes.
F2/S4: 9 names, hashes and mtimes match, zero false successes.
F2/S6: 9 names, hashes and mtimes match, zero false successes.
F3/S1: 9 names, hashes and mtimes match, zero false successes.
F3/S4: 9 names, hashes and mtimes match, zero false successes.
F3/S6: 9 names, hashes and mtimes match, zero false successes.
F4/S1: 9 names, hashes and mtimes match, zero false successes.
F4/S4: 9 names, hashes and mtimes match, zero false successes.
F4/S6: 9 names, hashes and mtimes match, zero false successes.
F1/S8: 9 names, hashes and mtimes match, zero false successes.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.76s
```

## 4단계 이후 원본 보호 재검토

수정 전에 보호 판정과 디스크 형식 시험 7개가 실패했다. 기존 게이트는 틀린 보고서 7종을 통과시켰고, 잘못된 시험 환경 6종에서도 임시 폴더 생성 단계에 진입했다. 수정 후 모두 통과했다. 마운트 옵션 조합과 적층 장치 관계는 합성 커널 기록으로 확인했다. 일회용 루프에서는 실제 마운트, 이미지 경로를 가린 읽기 전용 바인드, 카탈로그 생성 전 dump 거부, 안전한 형제 폴더 복구를 확인했다.

코드 형식, 정적 검사, Rust 시험 항목 24개가 모두 통과했다. 정상 이미지 8개는 dumpe2fs 결과와 일치했다. 이미지 13개의 복구 파일 117개는 삭제 전 기록과 일치했다. 추가 블록 배치 시험 2종, 새로 생성한 이미지의 파일 36개, UTF-8 이름을 가진 17,066바이트 파일도 통과했다. 작업 경로에 남은 마운트와 루프 연결은 각각 0개였다.

```text
cargo fmt --check (exit 0)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.28s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
F1/S8: 9 names, hashes and mtimes match, zero false successes.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.91s
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
Holdout: 2 KiB ext4, UTF-8 path and 17066 original bytes checked.
```

## 새 이미지·장치 내보내기 검증

기능 추가 전에는 이미지·루프 시험 모두 새 옵션을 인식하지 못해 실패했다. 수정 후 64 MiB 원본에서 파일 9개(2,129,330바이트)를 24 MiB ext4 파일시스템으로 복구했다. 독립 도구로 읽은 해시, 접근 모드, 소유자·그룹, 시각이 삭제 전 기록과 일치했다. 옛 카탈로그와 UTF-8이 아닌 이름으로 ext3에 복구하는 시험도 통과했다. 검증용 이미지 한 바이트를 바꾸자 오류 코드 1을 반환했다.

```text
cargo test --locked --test export (구현 전)
error: unexpected argument '--target-kind' found
scripts/test_export_loop.sh (구현 전)
expected 20, got 2
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings (exit 0)
cargo test --locked --test export
67108864 -> 25165824 bytes; 9 independent hash and inode checks passed
scripts/test_export_loop.sh
PASS: 9 file hashes, missing/mismatched confirmation, insufficient capacity, source overlap, shared and nested loop backing, mounted refusal, detached.
scripts/test_loop_safety.sh
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
scripts/test_live_maps.sh
F4 (DIND) sparse and large file hashes match
```

8 MiB 장치는 쓰기 전에 거부했고 32 MiB 장치에는 정상 기록했다. 중간 시험에서 원본이 빈 백킹 이미지일 때 겹침 판정보다 Ext 서명 오류가 먼저 나와 검사 순서를 고쳤다. 스트리밍 적용 뒤 관리자 소유 매니페스트의 권한이 0600이 되어 독립 재검사도 일회용 마운트에서 관리자 권한으로 읽도록 했다. 종료 후 남은 시험용 루프와 마운트는 0개였다.

전체 cargo test --locked에서 Rust 시험 27개가 통과했고 실패와 무시된 시험은 0개였다. 기존 디렉터리 복구도 원본 이미지 13개에서 파일 117개를 대조했다.

## 삭제 파일 성공 판정과 원본 보호

수정 전에는 디렉터리, 파일시스템 이미지, 루프 장치에 덤프할 때 세 파일이 잘못 성공 처리됐다. 수정 후에는 세 출력 모두 files_partial/에 기록하고 ok=false로 표시한다. 체크섬이 틀린 inode 표에서 특정 파일 기록 전체를 잃은 네 번째 사례도 이전 사본을 성공 처리하지 않는다. 기존 시험 이미지 13개의 파일 117개는 경로·내용 해시·수정 시각이 모두 일치했다.

기존 코드는 경로 상태 4개를 15번 방문했고, 파티션 상위 디스크를 점유한 장치를 빠뜨렸다. 그룹 크기가 1블록인 입력과 체크섬이 틀린 저널 블록 목록도 통과시켰다. 시험 이미지 생성기는 root로 실행한 상황을 모의했을 때 준비 단계에 진입했다. 이 시험은 모두 수정 후 통과했다. 바이너리 취소 기록, 손상된 취소 기록, 같은 트랜잭션의 취소 순서는 기존 구현도 커널의 동작과 일치했다.

최종 Cargo 시험은 33개 통과, 실패 0개, 건너뜀 0개였다. 세 루프 시험 뒤 작업 폴더에 연결된 장치와 마운트는 각각 0개였다.

```text
cargo fmt --check (종료 코드 0)
cargo clippy --locked --all-targets -- -D warnings (종료 코드 0)
cargo test --locked (종료 코드 0)
checksum_lost_inode_identity: UNVERIFIED False
F1/S8: 9 names, hashes and mtimes match, zero false successes.
scripts/test_loop_safety.sh: output guards 20; live refusal 22; LIVE_SOURCE; detached.
scripts/test_export_loop.sh: latest_extent_unreadable: ('UNVERIFIED', False, 'files_partial/study/large.npy')
scripts/test_live_maps.sh: F4 (DIND) sparse and large file hashes match
```

## 3차 출력 검토

F3 이미지 사본에서 성공으로 잘못 보고되던 7개 파일이 디렉터리·이미지·전용 루프 출력 모두에서 files_partial로 분류됐다. 별도 이미지에서 저널 기록이 중단되자 5개였던 성공 표시가 세 출력 모두 0개가 됐다. 수정 전 파티션 검사는 전체 디스크의 다른 매핑과 루프 사용을 모두 허용했다. 이미지 크기만큼만 여유가 있어도 허용했고 작은 디렉터리 출력은 거부했다. 블록 장치 출력은 캐시 비우기 없이 재검증했다. 모의 루프 단위 시험은 호스트 장치 경로 3개를 조회했다.

전체 Cargo 시험 42개 통과, 실패·건너뜀 0개. 원본 정답이 있는 13개 이미지의 117개 파일은 삭제 전 기록과 일치했다. Rust 단위 시험 26개의 시스템 호출 추적에서 호스트 블록 장치 경로 조회는 0건이었다. 전용 루프 시험 3종도 통과했다. 별도 한계 시험에서 NPY의 유효한 숫자만 바꾸고 할당·형식 기록을 유지하면 삭제 전 해시가 달라도 성공 판정이 유지됐다. D10·D20에 이 한계를 기록했다.

```text
cargo fmt --check (종료 0)
cargo clippy --locked --all-targets -- -D warnings (종료 0)
cargo test --locked (종료 0)
unreadable_later_bitmap UNVERIFIED False
invalid_compressed_checksum UNVERIFIED False files_partial/study/compressed.mat
F1/S8: 9 names, hashes and mtimes match, zero false successes.
scripts/test_unit_devices.sh (종료 0)
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
```

## 4차 출력 검토

F3 시험 이미지에서 길이가 0으로 잘린 후 다른 MATLAB 본문이 들어간 파일이 성공으로 표시됐다. 수정 후 디렉터리·이미지·루프 출력 모두 이 파일과 삭제 완료 기록이 없는 파일을 미검증으로 분류했다. 마지막 연결 사본이 빈 일반 절단 사례는 결과에 없었다. 이미지 출력은 버전 3 카탈로그에 넣은 잘못된 성공 판정도 다시 계산했다. 주 장치 번호가 259인 읽기 전용 일회용 파티션에서는 상위 loop에 대한 커널 신원 조회 성공을 추적했다.

수정 전에는 임시 공간이 1바이트 부족하거나 디렉터리 계획 크기가 0이어도 허용했다. 파티션의 원본 파일명만으로도 검사가 통과했고 추적 패턴은 /dev/mapper/data를 놓쳤다. 첫 Clippy 검사에서 중첩 조건 경고가 나왔다. 최종 서식·Clippy·빌드·전체 Cargo 시험은 통과했다. 46개 통과, 실패와 건너뜀은 0개였다. 시스템 호출을 추적한 단위 시험 29개와 전용 루프 시험 3종이 통과했고 작업 경로에 남은 루프와 마운트는 0개였다.

```text
orphan_or_truncate signal.m UNVERIFIED False
F1/S8: 9 names, hashes and mtimes match, zero false successes.
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
```

## 5단계 계획과 구현 전 결과

S2·S3·S7의 삭제 전 해시와 블록 배치를 먼저 고정했다. 4.4의 형식별 시험을 추가한 뒤 저널 후보, 고아 매핑, 빈 블록 카빙 순으로 연결하고 세 복구 경로의 성공 판정과 원본 해시를 대조하는 계획이다.

기존 코드는 S2의 손상 구간을 이미 정확히 찾았다. S3에서는 빈 블록 후보가 0건이었고 S7에서는 파일 이름과 inode 이력을 제거한 보조 이미지에서 원본과 일치하는 파일이 0개였다. ext3 간접 블록 보조 시험도 같은 이유로 실패했다. 형식 검사 7개는 새 분석기 진입점이 없어 빌드부터 실패했다.

| 게이트 | 결과 |
|---|---|
| S2 일부 덮어쓰기 | 2,097,280바이트 배열에서 [1,892,352, 2,088,960) 구간이 재할당됐다. 저널과 카빙 모두 정확히 PARTIAL로 표시했다. 카빙은 그 구간을 0으로 채웠고 잘못된 성공은 0건이다. |
| S3 저널 순환 | 3블록 이하 코드 파일 4개 모두 삭제 전 해시가 일치했다. 블록 위치로 이름을 붙였고 저널 후보와 성공 판정은 0건이다. 디렉터리와 디스크 이미지의 결과가 일치했다. |
| S7 깊은 extent 트리 | 5조각에 걸친 12 MiB 파일을 원래 리프 블록을 지운 뒤에도 저널에서 복원했다. inode 이력이 없는 두 보조 이미지에서 저널 리프와 미할당 리프가 각각 같은 해시를 냈다. 둘 다 낮은 확신도로 보고했다. |
| 4.4 형식 수정 7개 | MAT 바이트 순서·짧은 태그·압축 변수명과 길이·MAT 7.3, HDF5 EOF, NumPy 미상 길이, 텍스트 마지막 블록을 각각 검증했다. |

ext3 간접 블록으로 513블록 배열의 원본 해시를 재현했다. 미초기화 그룹의 백업 메타데이터 제외, 1 KiB 블록 두 개에 걸친 HDF5 유저블록, 이전 카탈로그와 잘못된 카빙 성공 표시의 재계산도 검사했다. D26~D28에 추정 결과의 한계와 HDF5 EOF, S7 리프 선택의 근거를 기록했다.

릴리스 빌드로 빈 10 GiB 스파스 ext4 이미지를 스캔하는 데 60.79초가 걸렸다. 300초 기준을 통과했으며 원본 해시가 일치했다. 이 시간은 해당 호스트에서 원본 해시 계산과 카탈로그 생성을 포함한 값이다.

`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --no-fail-fast` 모두 종료 코드 0이었다. 전체 시험 58개 통과, 실패·건너뜀 0개다. 이전 13개 시나리오의 117개 파일도 이름·해시·수정 시각이 모두 일치했다. `scripts/test_unit_devices.sh`는 단위 시험 39개에서 실제 장치 경로 접근이 없음을 확인했다. 작업 폴더에 남은 루프 연결과 마운트는 0개다.

### 단계 5 교차 검토 수정

64 MiB 시험 이미지에서 각각 40 MiB를 주장하는 두 고아 매핑을 검사했다. 한도를 넘긴 후보를 건너뛴 뒤에도 저널 파일과 뒤쪽 스크립트가 복구됐고, 같은 첫 블록을 공유하는 파일 3개의 출력 내용도 각각 일치했다. 다른 이미지에 짧은 스크립트 4,100개를 넣어 추론 후보가 4,096개에서 멈추고 카탈로그에 경고가 저장되는 것을 확인했다. 두 이미지의 시험 전후 해시가 일치했다.

추론은 두 번의 탐색마다 앞쪽 16 GiB를 검사하며 블록·후보 사이에서 180초 기한을 확인한다. 추정 출력은 파일시스템 크기와 1 GiB 중 작은 값, 형식 판별용 읽기는 별도 1 GiB로 제한한다. 블록 그룹이 65,536개를 초과하면 추론을 생략한다. MAT v5는 파일당 64 MiB까지 확인하고 압축 해제량은 32 MiB로 제한한다. 저널 복구와 원본 해시 계산은 별도로 수행한다. 카탈로그 버전 6부터 이전 카탈로그의 추론 결과를 같은 원본에서 다시 계산한다.

최종 형식 검사와 Clippy 경고 검사를 통과했다. 전체 시험 64개 통과, 실패·건너뜀 0개다. 초기 단위 시험에서는 실행 파일 프로젝트에 라이브러리 대상을 지정한 오류와 Rust의 중복 가변 참조 컴파일 오류를 바로잡았다. 최종 명령과 출력은 영문 PROGRESS의 같은 항목에 기록했다.

## 단계 6

보조 흔적과 파일 간 참조를 이용해 추정 이름과 근거를 함께 기록한다. S3에서 원래 내용은 9/9개가 일치했고 원래 이름은 0/9개(0%)가 일치했다. 작은 코드 파일 4개의 이름도 0/4개였다. 두 MAT 파일에서 공통 변수명으로 추정한 이름은 모두 틀렸고 나머지 7개는 블록 이름을 유지했다. S3의 복구 성공 표시는 0건이었다.

S5에서는 셸로 덮어쓴 파일의 이전 경로와 7,040바이트 전체가 삭제 전 기준값과 일치했다. 이전 판으로 표시했으며 성공 판정은 거짓이었다. 구현 전에도 S5는 통과했고 S3 근거 출력과 Git 사본 추출 시험은 실패했다. 별도 이미지에서 빈 Git 객체·여러 블록의 객체·손상된 압축·Vim 헤더·파이썬 캐시·MATLAB 자동 저장본·셸 기록·코드 참조를 시험했다. 독립 이미지에서는 한글 경로와 원래 18,699바이트를 확인했다. 모든 복구 시험은 분리한 이미지에서 수행했으며 전후 원본 해시가 일치했다. 제약과 판정 근거는 D29·D30에 기록했다.

최종 서식·Clippy 검사와 전체 시험 60개가 통과했다(실패 0개, 생략 0개). 임시 경로에 `..`를 넣은 중간 실행에서 가상 마운트 경로 비교 시험 하나가 실패해 작업 폴더 아래의 정규 절대 경로로 다시 실행했다. 장치 접근 추적 검사에서는 단위 시험 39개가 통과했다.

## 5·6단계 통합

합친 직후에는 스캔이 끝났지만 Git 전용 경고와 압축 레벨 3 객체가 누락돼 재현 시험 2건이 실패했다. 수정 후 64 MiB 이미지에서 14 MiB 객체 4개와 저널 파일, 뒤쪽 스크립트를 찾았다. Git 탐색에서 풀어 보는 바이트는 원본 파일시스템 크기와 1 GiB 중 작은 값까지 허용한다. 기존 전체 출력 한도도 유지했다. 레벨 3 객체의 식별값과 두 원본 이미지의 해시를 확인했다. 두 브랜치에서 만든 버전 6 카탈로그는 같은 이미지에서 다시 계산한다. 전체 Cargo 시험 73개가 통과했고 실패와 건너뜀은 0개였다. 이미지 재현 2건은 Cargo 시험 한 항목에 포함했다.

```text
cargo fmt --check (exit 0, no output)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 6.18s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.77s
python3 tests/stage6_carve_overlap.py ./target/debug/necrofs -v (exit 0)
Ran 2 tests in 17.498s

OK
```

## 5·6단계 교차 리뷰

Cargo 시험 74건 모두 통과. 전용 loop 출력의 저널·Git·Vim 파일을 마운트 없이 확인했다. 첫 충돌 시험에서 서로 다른 블록 번호를 가진 후보를 써서 순번을 시험하지 못했다. 같은 내용을 가리키는 경로 세 개로 시험 조건을 바로잡았다.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.49s
cargo test --locked (exit 0)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.52s
tests/stage6_block.sh (exit 0)
11 candidates written to /dev/loop0
```

## 7단계

main 93f9d15에서 설계 §§6.3, 6.10, 7.7을 검증했다. 삭제 사건을 저널 순서로 표시하며 scan·filter·dump가 같은 선택 조건을 사용한다. 영어·한국어 안내서를 내장했고, 에이전트는 plan으로 실행 인자를 얻고 마지막 result에서 성공·오류와 다음 행동을 읽는다.

| 항목 | 실측 |
|---|---|
| 거짓 성공 | 17개 이미지에서 후보 141개를 출력했다. 성공으로 표시한 118개의 복구 경로와 삭제 전 SHA-256이 모두 일치했다. 거짓 성공 0개 |
| S1 / S4 / S6 | F1~F4에서 각 시나리오별 경로·해시 36/36개 일치. S4는 메모리에서 저널을 적용 |
| S2 | 부분 복구. 손상 구간 [1892352, 2088960)바이트가 정답과 일치 |
| S3 | 작은 코드 4/4개 내용 일치. 원래 파일명은 코드 0/4개, 전체 0/9개. 원래 이름 9개는 이미지 전체에서도 바이트열로 찾을 수 없었음 |
| S5 / S7 / S8 | 덮어쓰기 전 코드 1개 일치. 12 MiB 파일의 5개 조각을 합친 해시 일치. 파일 번호를 재사용한 현재 세대를 제외하고 삭제 파일 9/9개 일치 |
| 원본 불변 | 고정 이미지 17/17개, 이름 비교용 사본 2개와 성능 이미지의 전후 해시 일치. 명령 8개의 시스템 호출을 추적해 원본을 연 7회 모두 읽기 전용임을 확인. doctor는 권한·메타데이터만 조회 |
| 성능 | 10 GiB 스파스 이미지(실제 할당 73,678,848바이트)를 새 카탈로그로 스캔하는 데 24.91초. 원본 해시 2회와 빈 공간 검사·카탈로그 저장 포함. 시험 코드 1개 해시 일치, 경고 0개. OS 파일 캐시는 비우지 않음 |
| 추가 이름 단서 | 별도 이미지에서 스크립트 2개를 비교. 해시 목록이 없으면 원래 이름 0/2개, 있으면 2/2개. 내용의 복구 상태는 두 경우 모두 추정으로 유지 |
| 에이전트 | S1에서 계획이 만든 명령을 셸 없이 차례로 실행해 경로·해시 9/9개 일치. 도움말 13개, 두 언어 안내서의 명령 예제, 종료·상태·이벤트 코드 설명을 검사. 실제 결과·예제로 JSON 스키마 7종 검증 |

재현 명령은 TESTING.ko.md, 지표와 한계는 RESULT.md에 기록했다.

명령 출력 끝부분. 전체 테스트 78개 통과, 실패·무시 0개.

```text
cargo fmt --check: exit 0 (no output)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.14s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.52s
```

## 7단계 교차 리뷰 재검증

고정 이미지 17개에서 출력 141개를 검사했다. 성공으로 표시한 118개는 모두 원래 경로와 독립적으로 계산한 해시가 맞았고 나머지 23개에는 성공 표시가 없었다. 초기 시험에서 모든 이전 판에 미검증 상태를 요구했더니 전체가 손상된 4개에서 실패했다. 최종 시험은 온전히 남은 이전 스크립트와 전체가 손상된 이전 판의 상태·손상 구간을 따로 확인한다. Windows 줄바꿈 이름 단서는 카탈로그 형식 변경 전의 실행 파일에서 기존 기록 재검사가 실패했고, 10판에서는 이전 기록을 다시 스캔한다.

임시 이미지와 마운트하지 않은 전용 loop로 원본 겹침, 부족한 용량, 덮어쓰기 승인, 기록 후 재읽기와 해시 불일치 거부를 확인했다. 보고서 규격 7종을 확인했고 10 GiB 성능 시험 두 종류 모두 가상 메모리 512 MiB 제한에서 통과했다. 측정값은 RESULT.md에 적었다.

```text
cargo fmt --check  (exit 0)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 08s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.44s
81 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 단계 8 이름 복구

같은 이미지에서 두 판이 출력한 파일을 직접 해시해 이름을 대조했다. 이름 일치는 대량 삭제 0/48개에서 32/48개, 디렉터리 통째 삭제 0/36개에서 34/36개, 번호가 붙은 이웃이 있는 조건 0/48개에서 24/48개, 저널 사본에 이름 하나가 가려진 조건 8/9개에서 9/9개로 늘었다. 기존 S3에서는 두 판 모두 스크립트 네 개의 본문만 회수했다. 오래된 헤더 때문에 틀린 추정이 한 건 있었지만 성공 표시는 없었다. 기존 고정 이미지 17개의 출력 141개 중 성공 표시 118개는 모두 원래 경로와 내용이 일치했다. 모든 비교에서 원본 해시가 보존됐다.

마운트하지 않은 전용 루프 장치 출력과 단위 시험의 장치 접근 추적을 통과했다. 가상 메모리 한도 512 MiB에서 10 GiB 희소 이미지는 28.4초, 전체를 채운 이미지는 58.6초에 검사했다. 최적화 빌드의 전체 시험 83개도 통과했다.

일반 빌드의 전체 시험 합계는 통과 83개, 실패 0개, 건너뜀 0개다.

```text
cargo fmt --check  (exit 0)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.52s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.19s
```

## 파일 번호 재사용과 이름 충돌 재검증

실제 rm 고정 이미지의 파일 9개는 삭제된 번호에 크기와 블록이 남지 않았고 9개 모두 저널로 이름과 내용을 확인했다. 번호가 재사용된 시험에서는 충돌하는 두 이름을 근거로 남기고 임시 이름을 유지했다. 첫 시험 준비 과정에서 다음 파일을 만들면서 예전 이름 흔적을 덮어쓴 것을 확인해 대조 파일을 삭제 전에 만들도록 순서를 바로잡았다.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.80s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.44s
87 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 단계 9 짧은 간접 블록 목록 복구

엔진 C는 ext3 파일의 간접 목록에 주소가 하나만 있어도 파일 구조의 길이와 미할당 블록 13개를 대조한다. 목록에서 읽은 주소와 별도로, 앞의 12개 위치를 추정했다는 표시를 카탈로그와 덤프 명세에 남긴다. 엔진 C의 기존 ext4 리프 복구와 엔진 E의 Git·Vim 추출은 기존 시험으로 재검증했다. 6.8의 블록 그룹별 중단·재개는 후속 범위다.

| 시험 | 실측 |
|---|---|
| F4 희소 사본의 단일 주소 조건 | NPY 1개, 49,280바이트의 출력 SHA-256이 원본 배열과 일치했다. 위치 추정 표시와 블록 번호 임시 이름이 남았다. 길이가 맞지 않는 대조군 3개에서 해당 목록을 근거로 한 후보는 0개였다. |
| 커널 삭제 고정 이미지 | 17개에서 후보 141개, 성공 표시 118개, 경로·해시가 틀린 성공 0개. 이미지 17개 모두 검사 전후 SHA-256이 일치했다. |
| 기존 엔진 C | F4의 직접·간접 블록으로 복구한 large.npy의 해시가 원본과 일치했다. S7에서는 5조각 파일의 저널 리프와 미할당 리프로 원본 해시를 각각 재현했다. |
| 마운트하지 않은 전용 루프 | 출력 9개의 기록 후 재읽기, 용량·확인·원본 겹침 검사 통과. 별도 시험에서 저널 파일과 Git·Vim을 섞은 출력 11개 검증 통과. |

```text
cargo fmt --check (exit 0, no output)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.24s
cargo test --locked --test stage9
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 14.72s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.42s
88 passed, 0 failed, 0 ignored (all test binaries combined)
scripts/test_export_loop.sh "$PWD/target/debug/necrofs" --unmounted-only
PASS: confirmation, capacity, overlap and cache-flushed readback on private unmounted loops.
tests/stage6_block.sh "$PWD/target/debug/necrofs"
11 candidates written to /dev/loop0
```

## 단계 10 — 시각·시간 간격 배열

빈 블록에 배치한 정상 배열 3개 모두 출력 바이트가 일치했다. 잘못된 헤더 4개는 NumPy 후보에 포함되지 않았다. 13판 카탈로그의 누락 후보도 같은 이미지에서 다시 찾았다.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 9.91s
cargo test --locked --test stage10
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.49s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.56s
89 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 마운트하지 않은 원본의 빠른 복구 추정

64 MiB 시험 이미지에서 빠른 스캔이 이름이 남은 파일 9개(2,129,330바이트)를 0.077초에 찾았다. 새 전수 카탈로그를 만드는 실행은 3.086초였다. 재생 전후의 할당 기록이 다른 이미지에서는 빠른 스캔에서 9개 모두 손상 의심으로 나왔고 전수 스캔에서 9개 모두 검증됐다. 저널 흔적이 사라진 별도 이미지에서는 빠른 스캔 0개, 전수 스캔 9개였다. 시험에 실제 장치를 사용하지 않았다.

| 검사 | 결과 |
|---|---|
| 수정 전 전체 시험 | 90개 통과, 1개 실패, 306.84초 |
| 수정 후 전체 시험 | 92개 통과, 1개 실패, 320.63초 |
| 마운트 기록, 저널 재생 전후 비교, 카탈로그 격리, 해시 두 번과 진행 출력 | 통과 |
| 형식 검사와 Clippy 경고 검사 | 통과 |

전후 모두 동일한 기존 시험에서 실행 환경이 시스템 호출 추적을 거부했다. 별도 시험에서는 잘못된 해시를 주자 되읽기 불일치가 검출되고 최종 출력 디렉터리가 생성되지 않았다.

```text
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.00s
cargo test --workspace --no-fail-fast (exit 101)
strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted
test dump_rejects_unsafe_targets_and_checks_written_bytes ... FAILED
error: 1 target failed:
    `--test stage7`
```

## Linux, macOS, Windows에서 디스크를 직접 읽기

necrofs는 이제 세 운영체제 모두에서 마운트하지 않은 디스크의 바이트를 직접 읽는다. 구간은 디스크 자체의 파티션 표나 Ext 슈퍼블록에서 찾고 `--partition`이나 `--offset`으로 고르며, 운영체제에 매인 것은 모듈 하나 뒤에 있다. 결정 D36~D47. 무엇을 어디서 실행했는지는 docs/PLATFORMS.ko.md에 있다.

Linux 개발 기계에서 잰 것이다. macOS와 Windows에서는 아무것도 실행하지 않았고, /dev의 실제 장치를 열지 않았다.

| 검사 | 결과 |
|---|---|
| 바꾼 뒤의 기존 전체 시험(`cargo test --locked --no-fail-fast`) | 시험 프로그램 18개에서 145개 통과, 실패 0, 건너뜀 0. 도움말 스냅샷은 새 옵션에 맞춰 갱신했다. 시스템 호출 추적 시험도 이번 실행에서 통과했다 |
| 단위 시험(`cargo test --bin necrofs`) | 105개 통과 |
| `cargo test --test portable` | 8개 통과: GPT 디스크 이미지(구간 목록, inspect, 빠른·전체 검사, filter, timeline, journal, plan, doctor, 폴더 복구), MBR 논리 파티션, 표가 지워진 디스크, 앞 1 MiB를 잃은 파일시스템, 같은 디스크 판단. 모든 복구에서 9개 파일 중 9개가 기록된 SHA-256과 일치 |
| 커널에 Ext 없음, Ext 도구 없음 | /proc/filesystems에 Ext가 없고 커널 모듈이 없고 /usr/sbin이 빈 격리된 마운트 이름공간에서 폴더 복구가 같은 해시 9개를 냈다. 그곳의 이미지 출력은 종료 20으로 끝나며 mke2fs를 지목했다 |
| 정적 검사 | `cargo fmt --check`와 `cargo clippy --all-targets -- -D warnings`가 x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu, aarch64-apple-darwin에서 경고 없음 |
| 빌드 | Linux glibc, Linux 정적 musl(이 실행 파일로 복구 한 번 실행), Windows x86_64 gnu(링크까지). macOS는 형식 검사만 |
| 이 기계의 장치 목록 | NVMe 디스크 하나와 USB 디스크 하나가 nvme, 그리고 usb·외장·`removable` 0으로 나옴. 열지 않음 |
| SQLite를 함께 넣은 릴리스 크기 | Linux 5,619,664바이트, 정적 5,687,504바이트, Windows 7,320,689바이트 |

시험하다 찾은 것: 1 KiB 블록 시험 자료의 저널에 첫 슈퍼블록의 사본이 있어, 파티션 표가 없을 때 파일시스템 안에 두 번째 파일시스템이 보였다. 이런 사본은 이제 무시하며 시험을 넣었다.

여기서 하지 않은 것: macOS나 Windows에서의 실행, 실제 USB 디스크 읽기, 속도 측정, GitHub 워크플로와 붙이기·떼기 스크립트(한 번도 실행하지 않음), 다시 연결한 뒤 검사를 이어 가기, tar 출력.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0, 출력 없음, 세 표적)
cargo test --locked --bin necrofs
test result: ok. 105 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
cargo test --locked --test portable
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
cargo test --locked --no-fail-fast
test result: ok. 105 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
145 passed, 0 failed, 0 ignored (시험 프로그램 18개 합계, 휴대용 시험 8개 포함)

## raw 디스크 직접 읽기, 읽기 전용 예외, 빠른·전체 검사, 이어 하기

사용자가 새로 정한 방향(마운트하지 않은 디스크를 직접 읽는 것이 기본, 대상은 디스크 + 시작 바이트 + 길이)에 맞춰 엔진을 고쳤다. 실제 장치·실제 마운트·실제 USB로는 확인하지 않았다. 고정 이미지, 직접 만든 전체 디스크 이미지, 꾸며 낸 mountinfo·sysfs 글, 흉내 낸 읽기 장치로만 시험했다.

| 항목 | 확인한 것 |
|---|---|
| PR #4 결함 1 | 충돌 직후 이미지(제자리 메타데이터가 옛 상태)에서 빠른 검사가 9개 중 4개만 손상으로 보고했다. 고친 뒤 빠른·전체 검사 모두 9개 검증. 고치기 전 `tests/scan_modes.py`는 `metadata_view` 단언에서 실패했다. |
| PR #4 결함 2 | 삭제가 없는 이미지에서 「후보 4개, 손상 100%」. 이제 삭제 파일 0개와 옛 판 4개를 따로 세고 전체 검사를 안내한다. |
| 기존 결과 유지 | 고정 이미지 21개의 전체 검사 카탈로그(후보 기록, 경고, 표별 행 수)가 PR #4 판과 같다. |
| 디스크 구간 | MBR·GPT·표가 깨진 디스크 이미지에서 두 파티션 각각의 검사·저널·타임라인·inspect·filter 결과가 파티션 이미지와 같다. 원본 해시도 같다. 구간으로 복구한 9개 파일의 해시가 정답과 같다. strace로 본 디스크 읽기 588회가 모두 구간 안이었다. 다른 구간의 카탈로그는 거부한다. |
| 읽기 전용 예외 | 파일시스템이 읽기 전용이면 받고 `READ_ONLY_MOUNT` 경고. 쓰기 가능, 읽기 전용 보기만(bind), 깨진 기록, 다른 네임스페이스에서만 활성인 경우는 종료 코드 22와 「어디·왜·할 일」. 도중에 쓰기 가능으로 바뀌거나 새로 마운트되면 결과 없이 22. 슈퍼블록 바이트가 바뀌면 1. |
| 같은 디스크의 다른 부분 | 쓰기 가능한 다른 파티션은 구간과 겹치지 않을 때만 받고 경고. 경계가 맞닿는 것은 겹침이 아니다. 위치를 모르면 거부. |
| 이어 하기 | 블록 그룹 8개 이미지 2종을 여섯 가지 방식(1·5·9·13번째 경계, 세 번 연속, 두 번 연속)으로 끊고 이어 한 카탈로그가 한 번에 한 검사와 같다. 다른 바이트·다른 구간·남의 파일인 진행 파일은 건드리지 않고 멈춘다. |
| 백업 메타데이터 | 첫 슈퍼블록을 지운 이미지: 그룹 1의 백업으로 9개 검증. 그룹 기술자 표를 덮어쓴 이미지: 백업 표로 9개의 내용은 정답과 같고 성공 표시는 0개. 모든 사본을 지우면 종료 1. 기존 시험(`stage5_limits`)의 F2 기대값 한 줄은 백업을 쓰게 되면서 바뀌었다(D55). |
| 읽기 오류와 빠짐 | 흉내 낸 장치: 섹터마다 3회 시도 뒤 기록, 이웃 섹터는 한 구간, 두 번째에 읽히면 기록 없음, 느린 장치는 결과가 같음. 장치가 빠지면 배드 섹터 기록 없이 `SOURCE_DETACHED`. |
| 견고성(TESTING 7.5) | 고정 이미지 4종에서 내용이 있는 블록 100개를 차례로 뒤집어 빠른 검사(그중 20개는 전체 탐색도)를 돌렸고 패닉이 없었다. |
| 교차 검사 | `cargo check --target x86_64-pc-windows-gnu`, `aarch64-apple-darwin` 통과. 그 대상에서는 오류형과 안전 계층(판정 자료형, 읽기 창, 읽기 크기 조절)만 컴파일된다. |

### 명세에서 아직 안 된 것

| 항목 | 상태 |
|---|---|
| 6.8 블록 그룹 단위 이어 하기 | 이번에 끝냄 |
| 7.5 블록 뒤집기 100개 | 이번에 끝냄(외부 라이브러리 없이 고정 난수) |
| `--partition <번호>`, 파티션 표 해석(`src/disk/`) | 그 뒤에 끝냄. 아래 합침 기록 |
| 맥·윈도 장치 읽기, 장치 목록, 사용 중 판단 | 그 뒤에 끝냄. 아래 합침 기록 |
| 화면(`ui`) | 그 뒤에 끝냄. 아래 두 칸 화면 기록 |
| 7.5 cargo-fuzz 타깃 | 안 됨 |
| 플러그인 실행기 | 안 됨(D32에서 별도 범위) |
| fast_commit 내용 해석, bigalloc, meta_bg, inline_data, 외부 저널, 암호화 | 감지와 경고만(명세가 다음 판으로 미룸) |
| L3 실제 루프·마운트 시험(`scripts/test_loop_safety.sh` 등) | 새 판정에 맞게 고쳤으나 sudo가 필요해 실행하지 않음 |
| 빈 공간 탐색의 읽기·해석 스레드 분리, 같은 곳 두 번 읽지 않기 | 안 됨. 전체 해시 두 번은 스레드로 나눴고 저널은 큰 덩어리로 읽는다. 고아 지도 탐색과 빈 블록 탐색은 여전히 각각 빈 공간을 읽는다 |
| 일련번호·모델로 같은 디스크 판단, 다시 꽂았을 때 자동 감지 | 안 됨. 같은 디스크인지는 전체 해시와 구간으로만 판단한다 |

```text
cargo fmt --check (exit 0, no output)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.05s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 76 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 181.52s
109 passed, 0 failed, 0 ignored (all test binaries combined)
cargo check --target x86_64-pc-windows-gnu
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.06s
cargo check --target aarch64-apple-darwin
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.08s
```

### 큰 이미지에서 잰 것

같은 기계에서 PR #4 판과 새 판을 최적화 빌드해 일반 파일 이미지로 쟀다(부하가 큰 공용 기계라 시간은 ±20%쯤 흔들린다). 실제 USB 장치에서는 재지 않았다.

| 이미지 | 판 | 검사 | 시간(초) | 읽은 양(GiB) | 읽기 호출 수 | 최대 메모리(MiB) |
|---|---|---|---:|---:|---:|---:|
| 10 GiB 희소 ext4 | PR #4 | 전체 | 33.1 | 39.55 | 57,242 | 6 |
| 10 GiB 희소 ext4 | 새 판 | 전체 | 26.4 | 20.07 | 13,479 | 27 |
| 4 GiB 꽉 찬(0xFF) ext4 | PR #4 | 전체 | 11.9 | 15.77 | 32,738 | 6 |
| 4 GiB 꽉 찬(0xFF) ext4 | 새 판 | 전체 | 10.9 | 15.78 | 14,605 | 17 |
| 4 GiB 꽉 찬 ext4 | PR #4 | 빠른 | 0.10 | 0.06 | 16,448 | 4 |
| 4 GiB 꽉 찬 ext4 | 새 판 | 빠른 | 0.05 | 0.00 | 5 | 6 |

전체 검사는 원본을 네 번 훑는다(시작 해시, 고아 지도 탐색, 빈 블록 탐색, 끝 해시). 새 판은 시작 해시 때 「탐색이 볼 것이 없는 블록」(앞 128바이트가 0이고 HDF5 표지가 없음)을 표시해 두고, 그런 블록만 있는 구간은 탐색에서 다시 읽지 않는다. 그래서 비어 있는 디스크에서는 읽은 양이 절반이 됐다. 0이 아닌 값으로 찬 빈 공간에서는 그대로다. 메모리가 는 것은 읽기 스레드의 앞서 읽기 버퍼(최대 4 MiB × 6)와 블록당 1비트 표시 지도 때문이다. 저장소의 10 GiB 성능 시험(`tests/stage7_performance.py`, 주소 공간 512 MiB 한도)은 16.3초에 통과했다.

4 GiB 이미지의 전체 검사를 실행 시간의 45%, 60% 지점에서 SIGKILL로 끊고 같은 명령을 다시 실행했다. 두 번 모두 이어 했고(`resumed: true`) 카탈로그가 한 번에 한 검사와 같았으며 진행 파일은 지워졌다.

```text
cargo fmt --check (exit 0, no output)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.07s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 77 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 143.12s
110 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 합침: 이식 계층과 검사 엔진을 한 프로그램으로

둘 다 `c92de3b`에서 시작한 두 가지를 합쳤다. 이식 계층(디스크 구간, Linux·macOS·Windows)이 바탕이고 그 위에 검사 엔진(빠른·전체 검사, 이어 하기, 백업 메타데이터, 읽기 전용 예외)을 얹었다. 결정 D60~D71. 엔진의 D35~D46은 D48~D59가 됐다. 아래는 모두 Linux 개발 기계에서 실행한 것이다. macOS와 Windows에서는 아무것도 실행하지 않았고 /dev의 실제 장치를 열지 않았다.

| 무엇 | 결과 |
|---|---|
| 원본을 여는 길 하나 | `disk::Selection::open`. 엔진의 `Window`, `Span`, `resolve_span`, `open_span`, `open_reader`는 없앴다. `--offset`과 `--length`의 이름과 뜻은 그대로이고, `--partition`이 엔진의 모든 명령에서 된다. |
| 세 운영체제에서 사용 중 판단 규칙 하나 | `safety::access`. Linux·macOS·Windows guard가 각각 `Vec<Use>`를 채운다. macOS와 Windows에서 시스템 자료를 그 목록으로 바꾸는 단계는 꾸며 낸 레지스트리·마운트·볼륨 자료로 여기서 시험한다(`safety/platform/macos/rules.rs`, `windows/rules.rs`). |
| 「장치가 빠짐」 오류 하나 | `Gone`, 종료 23, SOURCE_GONE. 오류 코드와 「아직 있는가」를 세 운영체제 모두에서 확인한다. |
| 디스크 신원을 쓰는 이어 하기 | 시험이 검사를 끊은 뒤 앞 1 MiB, 크기, 표본 밖의 한 바이트를 각각 바꾼다. 앞의 둘은 「다른 디스크」로, 셋째는 「원본 바이트가 다름」으로 멈추고, 바꾸지 않은 디스크는 같은 카탈로그로 이어 간다. |
| 첫 슈퍼블록 없이 찾아낸 파일시스템 | `tests/portable.rs`: 표가 없고 첫 슈퍼블록을 지운 디스크 이미지에서 `devices --source`가 `--offset`과 `--length`를 알려 주고, inspect·빠른 검사·dump가 그룹 1의 백업으로 파일 9개를 모두 SHA-256이 맞게 복구한다. 앞 1 MiB가 통째로 사라진 경우는 찾아서 inspect까지 되고 검사는 오류로 끝난다. |
| doctor | 쓰기 가능하게 마운트된 원본에서 종료 0, `ready: false`와 이유(꾸며 낸 마운트 표로 단위 시험). |
| 빈 공간 한도 | `--max-inferred-files`, `--max-inferred-bytes`. 단위 시험이 한도 3에 닿아 알림을 한 번 확인하고, 같은 카탈로그에서 더 높은 한도는 거부되며, 다른 카탈로그로는 모든 파일을 얻고, 끊긴 검사는 자기 한도로만 이어 간다. |
| 장치 이름 | `nvme0n1p1`, `mmcblk0p1`, `mmcblk0boot0`, 별명 링크, `disk4`·`rdisk4`·`disk4s2`, `E:`, `\\.\E:`, `\\?\Volume{GUID}\`, 여러 디스크에 걸친 볼륨, 오프라인 디스크, 번호가 빈 디스크 목록의 시험을 더했다. docs/PLATFORMS.ko.md의 표에 경우마다 진짜 기계를 쓰지 않았다고 적었다. |
| 합치다 찾은 것 | 저널 안의 슈퍼블록 사본이, 틀린 위치에서 시작하는 블록 그룹 하나짜리 파일시스템으로 「확인됨」 판정을 받았다. 이제 「확인 안 됨」으로 나열한다(D70). |

```
cargo fmt --check                                              (exit 0)
cargo clippy --locked --all-targets -- -D warnings             x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu, aarch64-apple-darwin: Finished, 경고 없음 (각각 exit 0)
cargo test --locked --no-fail-fast                             마지막 전체 실행(시험 프로그램 19개)은 검사 하나만 빼고 통과했고 그 하나를 고쳤다. 고친 곳에 걸린 프로그램은 다시 돌려 통과했다: 단위 시험 143개, portable 8개, scan_modes 1개, export 2개. 최종 판의 전체 실행은 끝나는 대로 아래에 적는다.
```

이 합침 뒤에 남은 것: Mac과 Windows에서는 아무것도 돌리지 않았다. GitHub 워크플로를 돌리지 않았다. 속도를 다시 재지 않았다. 기본이 아닌 그룹 크기로 만들었고 백업 사본으로만 찾은 파일시스템은 읽지 못한다. 화면은 다른 가지다.

## 두 칸 화면 (SPEC §6.12)

`necrofs tui`로 디스크나 이미지 고르기부터 복구까지 할 수 있다. 가상 터미널 시험은 고정 이미지 두 개로 140 MiB GPT 디스크를 만들고, 둘째 파티션을 골라 빠른 검사와 전체 검사, 표시, 미리보기, 추적을 거쳐 파일 두 개를 복구한다. 두 파일의 SHA-256이 삭제 전 정답과 같고, 디스크 이미지의 해시도 앞뒤가 같다.

| 확인한 것 | 결과 |
|---|---|
| 전체 디스크 이미지: GPT, 논리 파티션이 있는 MBR, 두 경우의 표를 지운 것 | 통과 |
| 영어와 한국어로 한 번씩 복구한 폴더가 manifest까지 같음 | 통과 |
| 검사 중 멈춤, 검사 중 SIGTERM, 일부러 낸 비정상 종료: 터미널이 돌아오고 남는 것이 없음 | 통과 |
| 검사 중 디스크가 빠짐, 다른 디스크가 꽂힘, 같은 내용이 새 이름으로 꽂힘(이미지 파일로 흉내 냄) | 통과 |
| 두 언어 모두 80×24에서 모든 화면과 대화 상자의 글이 잘리지 않음 | 통과 |
| 후보 10만 개에서 한 번 그릴 때 만드는 줄이 80개 미만 | 통과 |
| 이미지 네 개에서 기존 명령의 출력을 이전 실행 파일과 비교 | 명령 목록에 늘어난 한 줄 말고 같음 |
| 화면 코드의 x86_64-pc-windows-gnu·aarch64-apple-darwin 형 검사(아직 리눅스 전용인 모듈은 모양만 같은 것으로 대신함) | 통과 |
| 맥·윈도에서 실행, 실제 디스크, 실제 USB 뽑기 | 하지 않음 |

```text
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s)
cargo test --no-fail-fast
167 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 0.3.0: 화면, GitHub의 기계, 내려받을 묶음

위의 프로그램에 두 칸 화면을 합치고, GitHub 워크플로가 Linux·macOS·Windows에서 통과하게 한 macOS 떼기 시험의 고침도 합쳤다(커밋 `92d903a`, 합치기 전). 결정 D80~D94. Linux 개발 기계에서 실행한 것:

| 검사 | 결과 |
|---|---|
| `cargo fmt --check` | exit 0 |
| `cargo clippy --locked --all-targets -- -D warnings`: x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu, aarch64-apple-darwin | 각각 exit 0, 경고 없음 |
| `cargo test --locked --no-fail-fast` | 시험 프로그램 20개, 시험 239개, 건너뜀 0. 238개 통과. 화면 시험 하나가, 긴 임시 경로 때문에 두 줄로 나뉜 파일 이름을 한 줄로 기다리다 실패했다. 이제 그 파일을 직접 읽어 확인하며 화면 시험 7개가 모두 통과한다. 마지막 전체 실행은 이 절의 끝에 있다 |
| 디스크 전체 이미지에서 화면, 영어와 한국어 | 통과. README의 사진은 그런 이미지를 실제로 연 화면이다 |

그 과정에서 고친 것: Windows 드라이브 문자에 대해 나열한 오프셋을 엉뚱한 곳부터 세던 것(D92), 작업 디렉터리가 원본 디스크 위에 있으면 doctor가 포기하던 것(D93).

GitHub의 기계에서 돌 새 시험(써 두었고 아직 돌지 않음): 파티션 표와 첫 슈퍼블록이 없는 디스크, 디스크를 뗀 뒤 이어 가는 검사, 시스템 디스크를 쓰이는 중으로 판단하기, macOS에서의 화면.

마지막 전체 실행:

```text
cargo fmt --check                                     exit 0
cargo clippy --locked --all-targets -- -D warnings    exit 0 for all three targets
cargo check --target aarch64-unknown-linux-musl       exit 0
cargo test --locked --no-fail-fast                    exit 0: 20 programs, 239 passed, 0 failed, 0 ignored
cargo test --release --target x86_64-unknown-linux-musl --test portable    8 passed (the build that is packed)
```

### GitHub 기계에서의 첫 실행과 고친 것

커밋 `a416cc9`. Windows는 모두 통과했다. `C:`를 어느 이름으로 물어도 쓰이는 중으로 판단하기, 파티션 표 없는 디스크, 디스크를 뗀 뒤 이어 간 검사가 들어 있다. Linux와 macOS도 장치 시험을 통과했다(macOS는 두 번 중 한 번). 넷이 실패했고 고쳤다:

| 실패 | 원인 | 고친 것 |
|---|---|---|
| macOS의 화면 시험 7개 중 3개 | 시험이 언어를 `LANG`으로 정했는데 거기서는 시스템 언어가 앞선다 | `LC_ALL`. 언어가 한국어인 실제 Mac에서 세 번 잇달아 7개 모두 통과 |
| Linux에서 `tests/scan_modes.py`의 읽기 추적 | strace는 프로세스 번호를 다섯 칸에 맞추는데 GitHub의 번호는 네 자리였다 | 번호와 그 뒤의 빈칸을 모두 뗀다. 한 자리부터 일곱 자리까지 확인 |
| ARM Linux 묶기 | 그 기계에 bwrap도 strace도 없음 | 시험 작업과 같이 설치 |
| macOS에서 떼기, 두 번 중 한 번: 종료 코드 1(기대 23) | 사라지는 디스크가 약 3밀리초 동안 EBUSY로 답함(D95) | 답이 정해질 때까지 다시 묻는다. 실제 Mac의 가상 디스크로, 고치기 전 12번 중 4번 실패, 고친 뒤 40번 중 0번 |

```text
cargo fmt --check                                     exit 0
cargo clippy --locked --all-targets -- -D warnings    exit 0 for all three targets, and on a physical Mac
cargo test --locked --no-fail-fast                    exit 0: 20 programs, 241 passed, 0 failed, 0 ignored
on a physical Mac: unit tests 153 passed (4 need Linux tools), portable 7 passed, screen 7 passed
```

## FAT와 exFAT

exFAT, FAT32, FAT16, FAT12는 새 `src/fs_fat`이 읽는다(SPEC 6.13, D97~D106). 그림 파일은 모두 시험이 만들었고 도구, 마운트, 장치는 쓰지 않았다. 지운 파일은 VERIFIED가 되지 않는다. Linux 개발 기계에서 확인한 것:

```text
cargo fmt --check                                     exit 0
cargo clippy --all-targets -- -D warnings             exit 0
cargo test                                            exit 0: 21 programs, 263 passed, 0 failed, 0 ignored
  새로 생긴 것: fs_fat:: 19개(무작위로 망가뜨린 그림 파일 490개, 볼륨 전체를 도는 FAT 고리), tui 1개, tests/fat.rs 2개
cargo check --locked --all-targets --target x86_64-pc-windows-gnu        exit 0
cargo check/clippy --all-targets --target x86_64-apple-darwin, aarch64-apple-darwin, x86_64-pc-windows-msvc
                                                      exit 0 (그 시스템의 C 헤더가 없어 SQLite C 파일은 빈 목적 파일로 대신함)
cargo check --target x86_64-unknown-linux-musl --bin necrofs --test fat  exit 0
cargo check --all-targets --target x86_64-unknown-linux-musl            tests/tui.rs에서 실패(ioctl 인자 형), 이번 작업과 무관하게 전부터 그대로
```

하지 않은 것: Windows, macOS, 카메라, mkfs.fat, mkexfatfs가 만든 볼륨. macOS와 Windows에서는 컴파일 말고는 아무것도 돌리지 않았다.

## HFS+, HFSX, APFS

맥 디스크(HFS+, 저널 복구가 되는 HFS+/HFSX, 스냅샷·체크포인트·남은 B-tree 노드·클론·`com.apple.decmpfs` zlib/LZVN/LZFSE 압축 해제·비-macOS NFD→NFC 정규화·암호화 볼륨 거부가 들어간 APFS 컨테이너/볼륨)를 새 `src/fs_mac`이 읽는다(SPEC 6.14, D108~D113). Apple의 BSD-3-Clause LZFSE 라이선스 고지는 `docs/licenses/lzfse.txt`에 두었고, 비-macOS NFD→NFC 변환에 `unicode-normalization`을 쓴다. 모든 시험 이미지는 Rust 코드로 만들었고 디스크 도구·마운트·실제 장치는 쓰지 않았다.

최종 게이트 전에 해결한 초기 실패:
- `tests/mac.rs`가 `necrofs filter`에 `--filter` 대신 `--where`를 넘겨 실패(수정 완료).
- `src/fs_mac/hfs/volume.rs::build_plans`가 살아 있는 하드링크 프록시의 빈 포크를 사설 inode 대상의 포크와 비교해, 바뀌지 않은 하드링크를 `PREV_VERSION`/`PARTIAL`로 잘못 표시(대상 inode를 먼저 찾도록 수정 완료).
- 앞서 단위 시험에서 무작위 손상 뒤 크기·extent 범위가 묶이지 않아 60초 시간 초과가 난 문제, `decode_lzfse_v1` 헤더 길이와 FSE 표 구성 오류, Rust 1.100 clippy 경고도 모두 수정했다.

Linux 개발 기계에서 실행한 최종 게이트:

```text
cargo fmt --check                                       exit 0
cargo clippy --locked --all-targets -- -D warnings      exit 0 (경고 0)
cargo test --locked --no-fail-fast                      exit 0: 22 programs, 279 passed, 0 failed, 0 ignored
  신규: fs_mac:: 5(무작위 손상 200회 포함), tests/mac.rs 2
scripts/third_party_licenses.py (릴리스 대상 5개 모두)  exit 0
  x86_64-unknown-linux-musl:  94 components, 88 license texts
  aarch64-unknown-linux-musl: 94 components, 88 license texts
  aarch64-apple-darwin:       96 components, 91 license texts
  x86_64-apple-darwin:        96 components, 91 license texts
  x86_64-pc-windows-msvc:     88 components, 80 license texts
cargo check --locked --all-targets --target x86_64-pc-windows-gnu              exit 0 (기존 src/update.rs:948 미사용 import 경고 1개)
cargo check --locked --target x86_64-unknown-linux-musl --bin necrofs --test mac  exit 0
cargo check --locked --target aarch64-unknown-linux-musl --bin necrofs         cc-rs에서 실패(aarch64-linux-musl-gcc 미설치)
cargo check --locked --target {aarch64,x86_64}-apple-darwin --bin necrofs      ring/cc-rs에서 실패(Darwin C 툴체인 미설치)
cargo check --locked --target x86_64-pc-windows-msvc --bin necrofs             ring/cc-rs에서 실패(lib.exe / MSVC 툴체인 미설치)
```

하지 않은 것: 실제 macOS(`hdiutil`, `newfs_hfs`, `newfs_apfs`)가 만든 볼륨, 실제 `libcompression`이 압축한 `decmpfs` 파일, LZFSE `bvx2` 왕복 인코더 시험(`bvx-`, `bvxn`, `bvx1`만 왕복 시험 있음; `bvx2`는 명세 기반 구현), macOS·Windows 실기 실행 시험.

## NTFS

NTFS 볼륨은 새 `src/fs_ntfs`가 읽는다(SPEC 6.15, D114~D118). 새 의존성과 GPL 소스는 쓰지 않았다. 모든 그림 파일은 Rust 코드(`tests/common/ntfs.rs`)로 만들었고 `mkntfs`, 마운트, 루프 장치, sudo, 실제 장치는 쓰지 않았다. NTFS 후보는 Ext 방식 `VERIFIED`로 표시하지 않는다. Linux 개발 기계에서 확인한 것:

```text
cargo fmt --check                                                   exit 0
cargo clippy --locked --all-targets -- -D warnings                  exit 0
cargo test --locked --no-fail-fast                                  exit 0: 22개 프로그램, 281개 통과, 실패 0, 건너뜀 0
  새로 생긴 것: fs_ntfs:: 10개(무작위 손상·섹터 삭제 300개 60초 상한 포함), tui::tests::an_ntfs 1개, tests/ntfs.rs 3개
python3 scripts/third_party_licenses.py (배포 대상 5종)             exit 0
  linux-musl x86_64/aarch64: 94 components, 88 texts
  apple-darwin x86_64/aarch64: 96 components, 91 texts
  windows-msvc x86_64: 88 components, 80 texts
cargo check --locked --target x86_64-pc-windows-gnu                 exit 0 (12.54초)
cargo check --locked --target x86_64-unknown-linux-musl --bin necrofs --test ntfs  exit 0 (9.42초)
cargo check --locked --target aarch64-apple-darwin / x86_64-apple-darwin
                                                                    ring C 빌드에서 실패(Linux 호스트 cc에 macOS SDK/옵션 없음)
cargo check --locked --target x86_64-pc-windows-msvc                cc-rs에서 실패(Linux에 lib.exe 없음)
```

하지 않은 것: Windows나 `mkntfs`가 실제로 포맷한 볼륨 시험, macOS·Windows 실행 시험 및 CI에서의 macOS·MSVC C 컴파일.

## 가상 디스크 컨테이너와 이미지 복제 (`feat/images`)

읽기 전용 가상 디스크 컨테이너 어댑터(`src/disk/container/`: VHD 고정/동적, VHDX 고정/동적 CRC-32C 검증, QCOW/QCOW2 v1~v3 deflate, VMDK `KDMV` sparse/streamOptimized 및 안전한 단일 평면 서술 파일, VDI 고정/동적, Apple UDIF DMG raw/zero/zlib/LZFSE — 기존 `fs_mac` 디코더 재사용)를 `safety::reader::BlockReader::open`에 연결하고, `necrofs image create`(`whole_disk`/`partition` 구분, 불량 섹터 재시도, 이어받기 지도, 스트리밍 SHA-256, 부가 JSON)와 `necrofs image write`(컨테이너 실시간 해제, `SCOPE_MISMATCH`, 기본 `--dry-run`, 쓰기 확인 플래그 2개 필수, `--agent` 무조건 거부 종료 22, 재읽기 SHA-256 검증)를 추가했다. 새 외부 크레이트는 0개다.

중간에 잡혀 고친 실패:
- 첫 `cargo check`: `BlockReader`/`Vmdk` 재귀 크기(`Option<Box<Container>>`), 시험 이름(`Fat::new(32)`, `deleted_journal_data`), 미사용 항목 2개(`be16`, `SIG_FILE`), clippy 8건(`as_chunks`, `is_multiple_of`, 반복자).
- 첫 `tests/imaging.rs`: `--partition`/`--offset` 없는 `image create`가 `Selection::open`을 호출해 전체 디스크에서 `REGION_REQUIRED`로 실패 → `Selection::open_all`로 수정.
- 첫 전체 `cargo test`: `agent::tests::every_manual_command_parses_in_both_languages`가 `docs/agent/{outputs,safety}.{,ko.}md` 본문의 `` `necrofs image create` ``·`` `necrofs image write` ``를 명령 예제로 파싱해 실패(`necrofs ` 접두어 제거); `tests/scan_modes.rs`의 `strace` 검사가 raw `.img`에 `--offset`+`--length`를 줄 때 섹터 0 읽기를 감지(`Selection::open`에서 컨테이너 확장자가 없는 명시 구간은 `BlockReader::open_raw`를 쓰도록 수정).
- 첫 `x86_64-pc-windows-gnu` 점검: Windows `Identity` 열거형에 `len()`이 없어 `target_meta.len()`으로 수정.

최종 게이트 결과:
```text
cargo fmt --check                                                   exit 0
cargo clippy --locked --all-targets -- -D warnings                  exit 0
cargo test --locked --no-fail-fast (최초 실행)                      단위 243/244 + 통합 23/24 통과(위 2건 실패)
수정 뒤 재실행:
  단위(agent 매뉴얼, disk::container, image)                        6 통과, 실패 0
  통합(scan_modes, containers, imaging, export, portable)           통과, 실패 0
  실행 파일 25개 전체 합계                                          305 통과, 실패 0, 건너뜀 0
  새 시험: disk::container:: 3(퍼징 300회 0.23초 포함), image:: 2, tests/containers.rs 4, tests/imaging.rs 2
cargo check --locked --target x86_64-pc-windows-gnu --all-targets   exit 0 (4.75초)
python3 scripts/third_party_licenses.py (배포 대상 5종)             exit 0
  linux-musl x86_64/aarch64: 96 components, 90 texts
  apple-darwin x86_64/aarch64: 98 components, 93 texts
  windows-msvc x86_64: 90 components, 82 texts
```

하지 않은 것: QEMU·Hyper-V·VMware·VirtualBox·`hdiutil`이 직접 만든 실제 컨테이너 파일 시험, 실제 블록 장치 이미징·복원, macOS·Windows 실행 시험.

## v0.7.0 통합 (`release/0.7.0`)

v0.7.0 기능 번들 4개(`19A check/fsck`, `19B fs put/mkdir/rm + TUI P`, `19C 프로 포렌식 + zstd`, `19D E01·AFF4`)를 통합하고, 겹치는 파일을 정리했으며(`image create --split <BYTES>`에 `alias = "segment-size"`를 두어 raw 분할과 다중 분할 E01을 통합하고 `--compress none|zst|gzip`과 `--compression stored|deflate|snappy|lz4`를 구분), 버전을 `0.6.0`에서 `0.7.0`으로 올리고 TUI 스냅샷 7개를 갱신했다. 아울러 `README.md`, `README.ko.md`, `CHANGELOG.md`, `docs/SPEC.{md,ko.md}`(`§6.20`~`§6.23` 추가 및 KO `6.10`/`6.11` 순서 정렬), `docs/ONDISK.{md,ko.md}`, `docs/DECISIONS.{md,ko.md}`(`D134`~`D140`), `docs/TESTING.{md,ko.md}`, `docs/PLATFORMS.{md,ko.md}`, `docs/agent/`를 일관된 구조로 전면 정비했다.

검증 결과(`zstd =0.14.3`, `zstd-sys =2.1.2` BSD-3-Clause 고정):
```text
충돌 표식 / 마크다운 상대 링크 / 내부 앵커 / 민감 정보 검사            이상 없음
python3 scripts/third_party_licenses.py (배포 대상 5종)               PASS
  x86_64-unknown-linux-musl:   99 components, 92 license texts
  aarch64-unknown-linux-musl:  99 components, 92 license texts
  aarch64-apple-darwin:       101 components, 95 license texts
  x86_64-apple-darwin:        101 components, 95 license texts
  x86_64-pc-windows-msvc:      93 components, 84 license texts
cargo fmt --check                                                     exit 0
cargo clippy --locked --all-targets -- -D warnings (Linux)            exit 0
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets    exit 0
cargo test --locked --no-fail-fast (1차 실행)                          실행 파일 33개: 388 통과, 1 실패(0.6.0→0.7.0 TUI 스냅샷), 건너뜀 0
  새 통합 시험:
    tests/check_fsck.rs              11 통과, 실패 0
    tests/fs_write.rs                 5 통과, 실패 0
    tests/forensics_and_compress.rs   3 통과, 실패 0
    tests/forensic_containers.rs      4 통과, 실패 0
  src/tui/snapshots/*.snap 7개 갱신(0.6.0 → 0.7.0) 뒤 재실행:
    tui::tests::main_screens_look_as_recorded                         1 통과, 실패 0
  실행 파일 33개 합계                                                  389 통과, 실패 0, 건너뜀 0
```

하지 않은 것: 실제 USB·블록 장치, Windows·macOS 실행 시험, EnCase·FTK Imager·`aff4imager`·QEMU·Hyper-V·VMware·VirtualBox·`hdiutil`이 직접 만든 실물 이미지 시험.

## v0.8.0 릴리스 통합 및 검증 (XFS, Btrfs, F2FS, Rust 라이브러리 크레이트, S.M.A.R.T., 스마트 복제)

`20A`(XFS v4/v5 CRC32C)·`20B`(단일 장치 Btrfs)·`20C`(F2FS)·`20E`(S.M.A.R.T. 상태 점검·하드웨어 식별)·`20F`(스마트 사용 블록 이미징·직접 복제, `EXT4_BG_BLOCK_UNINIT` 수정 유지) 번들을 합치고, 작업 `20D`(공개 Rust 라이브러리 크레이트 `src/lib.rs` + `src/api.rs` + Cargo 피처 `cli`·`tui`·`update`)를 구현했으며, 버전을 `0.7.0`에서 `0.8.0`으로 올리고 `src/tui/snapshots/*.snap` 7개와 `README.{md,ko.md}`·`CHANGELOG.md`·`docs/{SPEC,ONDISK,DECISIONS,TESTING,PROGRESS}.{md,ko.md}`(`D141`~`D146`)를 갱신했다.

```text
scripts/third_party_licenses.py (배포 대상 5종 전체):
  x86_64-unknown-linux-musl     99 components, 92 license texts
  aarch64-unknown-linux-musl    99 components, 92 license texts
  aarch64-apple-darwin         101 components, 95 license texts
  x86_64-apple-darwin          101 components, 95 license texts
  x86_64-pc-windows-msvc        93 components, 84 license texts
cargo fmt --check                                                     exit 0
cargo check --locked --no-default-features --lib                      exit 0
cargo clippy --locked --no-default-features --lib -- -D warnings      exit 0
cargo clippy --locked --all-targets -- -D warnings (Linux)            exit 0
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets    exit 0
cargo test --locked --doc                                             5 통과, 실패 0, 건너뜀 0
cargo test --locked --no-fail-fast                                    실행 묶음 41개: 430 통과, 실패 0, 건너뜀 0
  신규 통합 시험:
    tests/xfs.rs                     3 통과, 실패 0
    tests/btrfs.rs                   2 통과, 실패 0
    tests/f2fs.rs                    3 통과, 실패 0
    tests/lib_api.rs                 2 통과, 실패 0
    tests/smart.rs                   4 통과, 실패 0
    tests/smart_clone.rs             6 통과, 실패 0
    Doc-tests necrofs                5 통과, 실패 0
```

하지 않은 것: 실제 NVMe/SATA/USB 장치, Windows·macOS 실행 시험, `mkfs.xfs`·`mkfs.btrfs`·`mkfs.f2fs`·EnCase·FTK Imager·`aff4imager`·QEMU·Hyper-V·VMware·VirtualBox·`hdiutil`이 직접 만든 실물 이미지 시험.

## v0.9.0 릴리스 통합 및 검증 (비교, 암호화 해제·볼륨 관리자, 원격·아티팩트, NTFS/HFS+ 쓰기, TUI, FFI, 퍼징 견고화)

완성된 7개 번들(`21A`~`21G`)을 `origin/main`(`v0.8.0`) 위에 통합했다. macOS `src/smart/nvme.rs` `dead_code` 린트 수정을 유지하고, `BlockReader`(`ReaderBacking::{Raw, Volume}` + `Backing::{Local, Remote}`), `image::create_inner`(`--out -` + TUI `Progress`), `check_report`, `fs_write`(`BITLOCKER_ENCRYPTED` + `READONLY_CONTAINER`), `api::diff`(`CollectRequest`)를 정합하게 맞췄으며, `necrofs`·`necrofs-ffi`·`python/necrofs` 버전을 `0.9.0`으로 올리고 `CHANGELOG.md`, `README.{md,ko.md}`, `docs/{SPEC,ONDISK,DECISIONS,TESTING,PROGRESS}.{md,ko.md}`(`D147`~`D153`), `src/tui/snapshots/*.snap` 7개를 모두 갱신했다.

```text
충돌 표식 / 민감 정보 grep / 마크다운 링크(39개 파일)               이상 없음(깨진 링크·앵커 0건)
scripts/third_party_licenses.py (배포 대상 5종 전체)                 통과(신규 외부 크레이트 0개)
  x86_64-unknown-linux-musl    99 components, 92 license texts
  aarch64-unknown-linux-musl   99 components, 92 license texts
  aarch64-apple-darwin         101 components, 95 license texts
  x86_64-apple-darwin          101 components, 95 license texts
  x86_64-pc-windows-msvc        93 components, 84 license texts
cargo fmt --all --check                                               exit 0
cargo check --locked --no-default-features --lib                      exit 0
cargo clippy --locked --no-default-features --lib -- -D warnings      exit 0
cargo clippy --locked --workspace --all-targets -- -D warnings        exit 0 (Linux)
cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets -- -D warnings  exit 0 (Windows)
cargo test --locked --doc                                             5 통과, 실패 0, 건너뜀 0
cargo test --locked --workspace --no-fail-fast                        실행 묶음 51개: 499 통과, 실패 0, 건너뜀 0 (`fs_write` BITLOCKER_ENCRYPTED 수정 후 `fs_write` 5/5·`fs_write_ntfs_hfs` 4/4 재통과)
  v0.9.0 신규 통합 시험:
    tests/diff.rs                    4 통과, 실패 0
    tests/unlock_volmgr.rs          11 통과, 실패 0
    tests/remote_and_artifacts.rs    3 통과, 실패 0
    tests/fs_write_ntfs_hfs.rs       4 통과, 실패 0 (`/usr/bin/ntfsfix -n` 종료 0 포함)
    tests/fuzz_all.rs               14 통과, 실패 0
    ffi/tests/abi.rs                 7 통과, 실패 0
    ffi/tests/c_smoke.rs             1 통과, 실패 0 (C99 정적 링크)
    ffi/tests/python.rs              1 통과, 실패 0 (Python 시험 12건 실행)
cargo build --locked --release --bin necrofs                          exit 0 (necrofs 0.9.0)
```

하지 않은 것: 실제 물리 장치, OS가 직접 만든 XFS·Btrfs·F2FS·NTFS·HFS+·BitLocker·LUKS·mdadm·LVM2 실물 이미지, Windows·macOS 실행 시험, 네이티브 `chkdsk`·`fsck_hfs` 검증, 원격 HTTP URL 위 볼륨 관리자 잠금 해제.
