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
