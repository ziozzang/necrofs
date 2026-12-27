# 출력 읽기

inspect는 기하 정보, 기능 비트와 이름, 위험 신호, 읽기 오류 구간을 출력한다. --live-tree는 현재 트리와 일반 파일 해시도 표시한다. dump는 검증된 후보를 files/에, 나머지를 files_partial/에 쓴다. manifest에서 엔진, 상태, 손상 구간, 삭제 시각, 원래 mtime을 확인한다. 카탈로그와 recovery.log에도 출력 경로 검사를 적용한다.

손상 범위는 원래 파일의 바이트 위치 [시작, 끝)이다. 카탈로그에는 블록 배치와 과거 inode·이름 근거가 있다. dump는 원래 파일명의 바이트와 초 단위 mtime을 복원한다. UTF-8이 아닌 출력 경로는 output_encoding=percent-bytes로 표시한다. manifest에는 입력·내용 SHA-256이, recovery.log에는 입력 식별값과 경고가 남는다.

이미지와 장치 출력은 복구한 일반 파일의 소유자·그룹 번호, 접근 모드, 기록된 시각과 소수초를 보존한다. 루트에는 매니페스트와 로그가 있다. 복구 성공은 부분 복구 후보를 포함한 모든 일반 파일을 다시 읽어 매니페스트의 해시와 대조했다는 뜻이다. 원본이 손상됐는지는 각 파일의 복구 상태를 확인한다.

후보 JSON과 덤프 명세, 타임라인 CSV의 `name_status`는 표시한 파일 이름의 근거를 뜻한다. `verified`는 해당 파일 번호의 같은 세대가 사용되던 때의 디렉터리 기록으로 확인한 이름이다. `estimated`는 추정 이름이고, `fallback`은 파일 번호나 블록 번호로 만든 임시 이름이다. 내용의 복구 여부는 별도의 `status`와 `ok`에서 확인한다. JSON의 `name_hypotheses`에는 후보별 이름과 증거 등급, 가중치, 출처가 있다. 가중치는 후보 정렬에 쓰며 정답 확률을 나타내지 않는다. 추정 경로의 `/recovered/` 아래에는 이름이 같은 파일을 구분할 블록 번호가 붙는다.

출력 파일시스템에서 만들 수 없는 이름이 있다. Windows는 `< > : " \ | ? *`, 제어 문자, 끝의 점과 공백, CON 같은 장치 이름을 거부하고, Windows와 macOS는 대소문자만 다른 이름을 같은 파일로 본다. 이런 이름은 `%HH` 표기나 접미사로 바꿔 쓰고, 해당 파일의 매니페스트 줄에 `output_changes`로 원래 이름, 쓴 이름, 이유를 남긴다. Linux에서는 `--portable-names`를 주지 않으면 아무것도 바꾸지 않는다. 이 옵션은 exFAT 드라이브 같은 대상에 Windows 규칙을 적용한다. `output` 경로는 언제나 `/`로 구분한다. Windows와 macOS에서는 매니페스트에 `not_preserved`도 들어가며, 그곳의 폴더 출력이 담지 못하는 것을 적는다.

폴더로 복구할 때는 원래 파일에 기록된 정밀도로 수정 시각을 설정합니다. 대상 파일시스템이 지원하면 1초 미만의 값도 보존합니다.

`image create`는 `<OUT>.json` 부가 메타데이터에 `scope`(`whole_disk` 또는 `partition`), `size_bytes`, `sha256`, `table_kind`, `filesystem`, `container_format`, `bad_ranges`, `complete`를 남깁니다. 중단되면 체크포인트 지도(`--map` 또는 `<OUT>.map.json`)를 통해 크기·위치·범위·표본 해시를 확인한 뒤 `--resume`으로 이어 복사합니다. `image write`는 기본 dry-run에서 대상 수정 없이 범위·크기·원본 SHA-256만 보여 주고, 실제 기록 뒤 `bytes_written`, `source_sha256`, `verified`, `verified_sha256`을 보고합니다.

통합 검사 보고서는 `live_files`, `deleted_files`, `previous_versions`, `candidates`를 함께 담고, 각 항목은 `kind`(`LIVE`·`DELETED`·`PREV_VERSION`), `status`(온전한 생존 파일은 `LIVE`, 손상된 생존 파일은 `PARTIAL`), `engine`(생존 파일은 `live`)을 갖습니다. 온전한 `LIVE`와 `VERIFIED` 파일은 `files/` 아래에 `ok: true`로 기록되고 나머지는 `files_partial/`에 들어갑니다. `--only` 지정 파일 검사와 매니페스트는 `scan_kind: "targeted"`, `only`, `not_examined`, `source_sha256: null`을 기록합니다.

`part list`는 `scheme`, `sector_size`, `disk_size`, `disk_guid`, GPT 상태 플래그(`primary_ok`, `backup_ok`, `protective_mbr_ok`, `copies_differ`, `backup_lba_stale`), `partitions`, `free_gaps`를 보고한다. 변경 하위 명령은 `mode`(`dry_run`, `written`, `out_image`), `written`, `bytes_written`, `before`, `after`, `operations`, `backup_path`(저장 시), `kernel_notified: false`, 그리고 OS 커널에 통지하지 않았음을 알리는 `notice`를 보고한다. `part resize`는 여기에 `resize_plan`(`filesystem`, `direction`, `current_bytes`, `target_bytes`, `min_bytes`, `max_bytes`, `unit_bytes`, `relocated_units`, `relocated_inodes`, `affected_files`, `warnings`)을 추가하며, `--out-image` 사용 시 `source_modified: false`를 남긴다.

포렌식 후보에는 한 번의 스트리밍 읽기로 계산한 `content_sha1`, `content_md5`, 섀넌 엔트로피 `entropy`(0.0~8.0), `mime`, MACB 시각(`atime`, `mtime`, `ctime`, `crtime`), 이상 징후 플래그(`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`, `HASHSET_MATCH`)가 함께 담긴다. `timeline --format bodyfile`은 Sleuth Kit `mactime` 11필드 형식을 출력하고, CSV는 `atime,mtime,ctime,crtime` 열을 포함한다. `dump --archive <FILE>`은 복구 파일을 디스크에 풀지 않고 `.tar.zst`/`.tar.gz`/`.tar` 스트리밍 아카이브로 바로 묶어 `manifest.json`, `recovery.log`, `SHA256SUMS`와 함께 저장한다. `image create --compress zst|gzip [--split BYTES]`는 `raw_sha256`, `compressed_sha256`, 분할 시 각 조각의 해시 목록 `parts[]`를 함께 기록한다.

E01·AFF4 컨테이너는 `devices --source`와 `inspect`에 `container_info`(사건·증거·조사관·설명, 형식, 분할 수, 압축 방식, 내장 MD5/SHA-1/SHA-256 해시)를 포함하며, `image create --format e01|aff4`는 `<OUT>.json`에 `format`, `md5`, `sha1`, `urn`, `compression`, `segments`를 남긴다. `check`는 `mode`, `target`, `issues`(`repairable`, `reason` 포함), `repaired`, `refused`, 쓰기 시 `kernel_notified: false`를 보고하고, `fs`는 `mode`, `op`, `path`, `bytes_written`, `warnings`, `kernel_notified: false`, `notice`를 보고한다.

`image create --used-only`는 `<OUT>.json`에 `used_only: true`, `logical_bytes`, `allocated_bytes`, `skipped_free_bytes`, `savings_ratio`, 파티션별 `partitions[]` 요약을 추가로 남긴다(GPT·MBR·부트 갭은 그대로 보존하며, 신뢰 가능한 할당 비트맵이 없는 파티션은 `BITMAP_UNAVAILABLE_FULL_COPY` 경고와 함께 전체 복사한다). `clone`은 `mode`(`dry_run` 또는 `cloned`), `written`, `bytes_written`, `source_size_bytes`, `target_size_bytes`, `smart`, `logical_bytes`, `allocated_bytes`, `skipped_free_bytes`, `savings_ratio`, `backup_gpt_relocated`, `new_uuids`, `before`, `after`, `resize_plan`, `verified`, `verified_sha256`, `kernel_notified: false`, `source_modified: false`, `warnings`, `notice`를 보고한다.

원격 HTTP/HTTPS `--source http://...` 또는 `https://...` 주소는 바이트 범위(`Range`) 요청과 64 KiB LRU 페이지 캐시(최대 16 MiB RAM)로 읽기 전용으로만 열며, 원본 이미지와 지원 컨테이너를 그대로 다룬다(쓰기 명령은 `REMOTE_SOURCE_READONLY`로 거부한다). `image create --out - [--compress none|zst|gzip] [--meta <PATH>]`는 raw/zst/gzip 바이트를 표준 출력으로 바로 흘려보내며, `-.json` 파일을 만들지 않고 메타데이터 JSON을 `--meta` 경로(미지정 시 stderr)로 기록한다. `artifacts`는 `filesystem`, `kind`, `sqlite`(`FREELIST`, `UNALLOCATED_CELL`, `WAL_FRAME` 출처가 표시된 `recovered_records` 포함), `lnk`, `prefetch`, `evtx`, `registry`, `zone_identifier`, `quarantine`, `warnings`를 보고한다.
