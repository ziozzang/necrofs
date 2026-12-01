# 이미지 작업 절차

원본 해시를 기록하고 별도 사본을 확보한다. 언마운트한 이미지를 검사한다. 복구 파일은 다른 매체에 쓴다. 읽은 뒤 이미지 해시를 대조한다. [구현 단계](../PROGRESS.ko.md) · [예정된 명령과 전체 절차](../SPEC.ko.md)

`necrofs inspect --source copy.img --json`으로 구조와 위험 신호를 읽는다. inspect는 표준 출력과 오류 출력만 사용한다. --target, --catalog, --log, --plugin-work-dir로 예정된 경로를 검사한다. SQLite 부속 파일도 검사한다. 종료 20이면 저장 위치를 바꾼다. 종료 22는 원본이 쓰기 가능하게 마운트된 상태다. 언마운트 사본을 우선 사용한다. 사람이 --force-live를 지정하면 LIVE_SOURCE 경고와 함께 읽는다. 일반 이미지에는 원래 하드웨어 정보가 없으므로 discard 지원 여부는 알 수 없음으로 표시한다.

현재 트리와 외부 목록을 대조하려면 `necrofs inspect --source before.img --live-tree --json`을 사용한다. inode 크기까지 내용을 읽어 해시하고 빈 구간과 미기록 extent는 0으로 처리한다. 경로의 비ASCII·제어·퍼센트 바이트는 %HH로 표현한다. 시각은 유닉스 초다. 읽기 오류가 있으면 해시가 없을 수 있다. 대형 이미지에서 구조 정보만 보려면 --live-tree를 생략한다.

`necrofs journal --source deleted.img --json`은 커밋 누락·체크섬 오류를 포함한 전체 저널을 읽는다. `necrofs timeline --source deleted.img --csv`는 삭제 사건을, `--json`은 블록 지도와 세대·이름 근거도 출력한다. 타임라인만으로 데이터 생존 여부를 확정할 수 없다.
