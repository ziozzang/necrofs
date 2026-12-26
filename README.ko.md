# necrofs

Ext3/Ext4 저널에서 삭제한 파일의 이름과 내용을 복구하기 위한 개발 중인 도구다. 마운트하지 않은 디스크의 바이트를 직접 읽으므로 운영체제에 Ext 지원이나 파티션 장치가 없어도 된다. Linux, macOS, Windows용으로 빌드되며, 각 운영체제에서 실제로 돌려 본 것은 [docs/PLATFORMS.ko.md](docs/PLATFORMS.ko.md)에 적었다.

`necrofs devices`로 디스크 목록을 본다(USB만 보려면 `--usb`). `necrofs devices --source disk.img`로 디스크나 디스크 전체 이미지 안의 구간을 보고, 거기 나온 `--partition`이나 `--offset`을 `inspect`, `scan`, `dump`에 붙인다. [English](README.md)

SQLite가 함께 빌드되므로 Rust와 C 컴파일러만 있으면 빌드된다. `cargo test --test portable`은 다른 것을 설치하지 않고도 어느 운영체제에서나 전체 흐름을 돌린다. Linux의 전체 시험 `cargo test`에는 Python 3.11 이상, zstd, e2fsprogs도 필요하다. 일반 시험은 커밋한 이미지의 압축을 풀어 일반 사용자 권한으로 읽는다. [단계별 결과](docs/PROGRESS.ko.md) · [명세](docs/SPEC.ko.md) · [시험](docs/TESTING.ko.md) · [설계 원문](docs/design/necrofs-v0.2-review.ko.md)

`cargo build --release`로 빌드하고 `necrofs inspect --source copy.img --json`으로 언마운트 이미지를 검사한다. 루프 장치 안전성 게이트는 `cargo build && scripts/test_loop_safety.sh`로 실행한다. [명령 안내](docs/agent/workflow.ko.md)

`necrofs inspect --source before.img --live-tree --json`으로 현재 파일의 경로·블록 목록·해시를 검사한다. 언마운트한 이미지에서 저널로 삭제 파일을 복구하려면 다음 명령을 사용한다. 복구용 매체에 카탈로그 경로와 비어 있는 출력 디렉터리 또는 새 디렉터리 경로를 지정한다.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

저널에서 파일을 찾지 못하면 고아 매핑과 미할당 블록의 흔적도 검사한다. 이름 단서와 Git 개별 객체도 살핀다. 추정 결과는 `files_partial/recovered/`에 저장하며 확신도가 낮다. [복구 엔진](docs/agent/engines.ko.md)

각 파일의 상태·손상 바이트 구간·SHA-256은 `manifest.json`에서 확인한다. 삭제 전에 독립적으로 기록한 해시가 있으면 복구한 내용이 원본과 일치하는지 대조할 수 있다.

## 새 이미지나 블록 장치로 복구하기

```sh
necrofs dump --source copy.img --target restored.img --target-kind image --dry-run
necrofs dump --source copy.img --target restored.img --target-kind image
```

자동 크기는 선택한 복구 파일 용량을 기준으로 계산한다. 원본보다 작은 장치에도 파일이 들어갈 수 있다. 기본 ext4에 파일과 메타데이터, 매니페스트를 저장한 뒤 모든 파일을 다시 읽어 검증한다. tar 입력을 지원하는 mke2fs와 debugfs가 필요하며 e2fsprogs 1.47.2에서 시험했다. 블록 장치는 마운트를 해제한 뒤 계획을 확인하고 덮어쓰기 옵션에 장치 경로를 그대로 적는다. [장치 사용 예와 작업 공간](docs/agent/workflow.ko.md)

## 자동 복구 절차

`necrofs agent-guide --ko`로 내장 안내를 읽는다. `necrofs --agent plan --source copy.img --target restored`는 파일을 만들지 않고 실행할 명령과 인자를 보여 준다. 에이전트는 표준 출력의 마지막 result와 복구 파일별 manifest 판정을 확인한다. `necrofs filter --source copy.img --filter status:partial`로 부분 복구 후보를 볼 수 있다.
