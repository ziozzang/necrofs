# necrofs 작업 규약

## 목적
삭제된 파일을 Ext3/Ext4에서 복구하는 도구. 실제 사고 복구에 쓰인다.
거짓 성공(내용이 다른데 ok로 보고)과 원본 훼손이 가장 나쁜 결함이다.

## 읽을 문서
- docs/SPEC.md: 최종 명세. 코드와 충돌하면 명세가 옳다.
- docs/ONDISK.md: 온디스크 오프셋. "미검증" 표시 항목은 픽스처로 확인 후 표시를 바꾼다.
- docs/TESTING.md: 테스트 계층과 합격 기준.
- docs/PROGRESS.md: 지금 어느 단계인지. 작업 시작 전에 읽고 끝날 때 갱신한다.

## 절대 규칙
1. 소스(디바이스, 이미지)는 safety::reader::BlockReader로만, O_RDONLY로만 연다.
2. /dev 아래 실제 장치를 열거나 mount, losetup, mkfs, sudo를 실행하지 않는다.
   테스트는 tests/fixtures/images의 이미지 파일만 쓴다.
3. 테스트를 통과시키려고 테스트, expected.json, 픽스처를 고치지 않는다.
   정답이 틀렸다고 판단되면 고치지 말고 DECISIONS.md에 근거를 적고 멈춘다.
4. #[ignore], todo!(), unimplemented!(), 빈 스텁으로 단계를 끝내지 않는다.
5. 파서 코드에서 unwrap, expect, 인덱스 패닉, 검사 없는 산술을 쓰지 않는다.
   디스크에서 읽은 모든 길이와 오프셋은 범위를 검사한다.
6. unsafe는 libc 호출 래퍼에만 쓰고 SAFETY 주석을 단다.
7. 지원하지 않는 기능을 만나면 조용히 건너뛰지 말고 경고 이벤트를 내고 기록한다.
8. 의존성 추가는 DECISIONS.md에 이유를 적는다.
   exhume_extfs 등 타 프로젝트 소스는 동작 이해용으로 읽을 수만 있다.
   코드, 주석, 구조체 정의를 복사하거나 옮겨 적지 않는다(GPL-3.0-only).
   오프셋과 레이아웃의 근거는 커널 문서와 픽스처 바이트로 한다.
9. 명세가 모호하거나 서로 충돌하면 추측하지 말고 DECISIONS.md에 질문을 적고,
   가장 보수적인 선택으로 진행한다.

## 매 작업의 마무리
- cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
- 위 세 명령의 실제 출력 끝부분을 PROGRESS.md에 붙인다.
- 이번 단계 게이트 항목별로 통과 여부와 근거를 적는다. 통과 못 한 항목은 그대로 적는다.

## 코드 규칙
- 온디스크 필드는 오프셋 상수와 함께 한 곳(fs_ext/layout.rs)에 둔다.
- 리틀엔디언(ext)과 빅엔디언(jbd2) 읽기 함수를 분리한다.
- 공개 함수에는 무엇을 읽고 어떤 오류를 내는지 문서 주석을 단다.
- 옵션을 바꾸면 --help 문구와 docs/agent를 같이 고친다.
