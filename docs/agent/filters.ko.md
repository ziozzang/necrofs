# 복구 후보 선택

scan·filter·dump에서 같은 조건을 쓴다. `--filter`를 반복하거나 전용 옵션과 함께 쓰면 모든 조건을 만족하는 파일을 고른다. scan은 전체 목록을 카탈로그에 저장한다. filter는 기존 카탈로그를 읽거나 메모리에서 스캔해 JSON의 files에 선택한 후보를 반환한다.

`deleted>=TIME`은 하한을 포함하고 `deleted<TIME`은 상한을 제외한다. UTC 날짜·RFC 3339 시각·유닉스 초를 받는다. 삭제 시각이 없으면 커밋 시각을 쓴다. 둘 다 없으면 시간 조건에서 제외한다. `uid:숫자`는 소유자를, `path-prefix:문자열`은 표시 경로의 대소문자와 %HH 표기를 그대로 비교한다. `engine` 값은 live, journal, orphan, carve, auxiliary, directory(FAT·exFAT), snapshot(APFS), checkpoint(APFS), mft(NTFS)다. `kind`(별칭 `state`) 값은 `live`, `deleted`(`del`), `prev`(`prev_version`)다. `status` 값은 `live`, `verified`, `partial`, `unverified`, `trimmed_suspect`다. `kind`, `engine`, `status` 값은 대소문자를 구분하지 않는다. 잘못된 식은 이미지 열기 전에 종료 코드 2를 반환한다.

```sh
necrofs filter --source copy.img --uid 1000
necrofs filter --source copy.img --uid 0
necrofs filter --source copy.img --path-prefix /study/
necrofs filter --source copy.img --path-prefix /recovered/
necrofs filter --source copy.img --deleted-after 2026-11-28
necrofs filter --source copy.img --deleted-before 2026-12-01
necrofs filter --source copy.img --deleted-after 1795824000
necrofs filter --source copy.img --deleted-before 2026-12-01T12:00:00Z
necrofs filter --source copy.img --filter 'deleted>=2026-11-28'
necrofs filter --source copy.img --filter 'deleted<2026-12-01'
necrofs filter --source copy.img --filter uid:1000
necrofs filter --source copy.img --filter path-prefix:/study/
necrofs filter --source copy.img --filter engine:journal
necrofs filter --source copy.img --filter engine:orphan
necrofs filter --source copy.img --filter engine:carve
necrofs filter --source copy.img --filter engine:auxiliary
necrofs filter --source copy.img --filter status:verified
necrofs filter --source copy.img --filter status:partial
necrofs filter --source copy.img --filter status:unverified
necrofs filter --source copy.img --filter status:trimmed_suspect
necrofs filter --source copy.img --filter engine:journal --filter status:partial
necrofs filter --source copy.img --uid 1000 --path-prefix /study/
necrofs filter --source copy.img --filter kind:live
necrofs filter --source copy.img --filter kind:deleted
necrofs filter --source copy.img --filter kind:prev
necrofs filter --source copy.img --filter engine:live
necrofs filter --source copy.img --filter status:live
necrofs scan --source copy.img --only '*.docx' --json
necrofs dump --source copy.img --only /work/report.pdf --target restored
```
