# necrofs

Ext3/Ext4 저널에서 삭제한 파일의 이름과 내용을 복구하기 위한 개발 중인 리눅스 도구다. [English](README.md)

Rust, Python 3, zstd, e2fsprogs를 설치한 뒤 `cargo test`로 검증한다. 일반 시험은 커밋한 이미지의 압축을 풀어 일반 사용자 권한으로 읽는다. [단계별 결과](docs/PROGRESS.ko.md) · [명세](docs/SPEC.ko.md) · [시험](docs/TESTING.ko.md) · [설계 원문](docs/design/necrofs-v0.2-review.ko.md)
