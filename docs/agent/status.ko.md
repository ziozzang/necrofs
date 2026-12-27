# 증거 상태 해석

VERIFIED는 내용 근거와 전 블록 미할당 확인을 요구한다. PARTIAL이면 손상 바이트 구간을 전달한다. UNVERIFIED는 생존 여부를 판정하기 어렵다는 뜻이다. TRIMMED_SUSPECT는 읽은 블록이 전부 0이고 원인은 미확정인 경우다. EXACT_EXTENT·MAPPED_ORPHAN은 블록 목록 출처다. 이름 근거는 별도다. 현재 트리의 SHA-256은 지금 읽은 내용의 식별값이다.

삭제 파일의 VERIFIED 판정은 삭제 기록, 파일 끝까지 이어지는 데이터 블록, 할당 이력, 읽기 결과와 지원 형식의 검사를 종합한다. 자체 체크섬이 없는 데이터의 값이 다른 유효한 값으로 바뀌면 이 검사를 모두 통과할 수 있다. 실험값이 삭제 전과 같은지 확인하려면 content_sha256을 삭제 전에 기록한 해시와 비교한다.

FAT와 exFAT에는 저널이 없어서 그 파일은 VERIFIED가 되지 않는다. RECORDED_RUN은 지운 항목에 모든 클러스터가 적혀 있다는 뜻이고, HEURISTIC은 첫 클러스터 뒤를 가정했다는 뜻이다. 사용자에게는 확인해 볼 단서라고 알리고, PARTIAL이면 `reused_by`의 살아 있는 파일 이름을 함께 알린다.

맥 디스크의 확실도는 높은 순서로 `SNAPSHOT`(APFS 스냅샷) ≥ `CHECKPOINT`(APFS 이전 기록 시점)·`EXACT_EXTENT`(HFS+ 저널) > `MAPPED_ORPHAN`(빈 자리에 남은 APFS 마디, 절대 VERIFIED 아님) > `HEURISTIC`이다. 모든 바이트가 0으로 읽히면 `TRIMMED_SUSPECT`, 다른 파일이 덮은 블록은 `PARTIAL`과 `reused_by`로 알린다. 암호화된 APFS는 `ENCRYPTED_APFS`로 멈춘다.
