# necrofs

Ext3/Ext4 저널에서 삭제한 파일의 이름과 내용을 복구하기 위한 개발 중인 리눅스 도구다. [English](README.md)

Rust, SQLite 개발 헤더, pkg-config, Python 3.11 이상, zstd, e2fsprogs를 설치한 뒤 `cargo test`로 검증한다. 일반 시험은 커밋한 이미지의 압축을 풀어 일반 사용자 권한으로 읽는다. [단계별 결과](docs/PROGRESS.ko.md) · [명세](docs/SPEC.ko.md) · [시험](docs/TESTING.ko.md) · [설계 원문](docs/design/necrofs-v0.2-review.ko.md)

`cargo build --release`로 빌드하고 `necrofs inspect --source copy.img --json`으로 언마운트 이미지를 검사한다. 루프 장치 안전성 게이트는 `cargo build && scripts/test_loop_safety.sh`로 실행한다. [명령 안내](docs/agent/workflow.ko.md)

`necrofs inspect --source before.img --live-tree --json`으로 현재 파일의 경로·블록 목록·해시를 검사한다. 언마운트한 이미지에서 저널로 삭제 파일을 복구하려면 다음 명령을 사용한다. 복구용 매체에 카탈로그 경로와 비어 있는 출력 디렉터리 또는 새 디렉터리 경로를 지정한다.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

각 파일의 상태·손상 바이트 구간·SHA-256은 `manifest.json`에서 확인한다. 삭제 전에 독립적으로 기록한 해시가 있으면 복구한 내용이 원본과 일치하는지 대조할 수 있다.
