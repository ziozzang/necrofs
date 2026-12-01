# necrofs

Ext3/Ext4 저널에서 삭제한 파일의 이름과 내용을 복구하기 위한 개발 중인 리눅스 도구다. [English](README.md)

Rust, Python 3, zstd, e2fsprogs를 설치한 뒤 `cargo test`로 검증한다. 일반 시험은 커밋한 이미지의 압축을 풀어 일반 사용자 권한으로 읽는다. [단계별 결과](docs/PROGRESS.ko.md) · [명세](docs/SPEC.ko.md) · [시험](docs/TESTING.ko.md) · [설계 원문](docs/design/necrofs-v0.2-review.ko.md)

`cargo build --release`로 빌드하고 `necrofs inspect --source copy.img --json`으로 언마운트 이미지를 검사한다. 루프 장치 안전성 게이트는 `cargo build && scripts/test_loop_safety.sh`로 실행한다. [명령 안내](docs/agent/workflow.ko.md)

`necrofs inspect --source before.img --live-tree --json`으로 현재 파일의 경로·블록 목록·해시를 검사한다. 삭제 전 저널 기록의 복원은 3단계부터다.
