# 증거 상태 해석

예정된 VERIFIED는 내용 근거와 전 블록 미할당 확인을 요구한다. PARTIAL이면 손상 바이트 구간을 전달한다. UNVERIFIED는 생존 여부를 판정하기 어렵다는 뜻이다. TRIMMED_SUSPECT는 읽은 블록이 전부 0이고 원인은 미확정인 경우다. EXACT_EXTENT·MAPPED_ORPHAN은 블록 목록 출처다. 이름 근거는 별도다. 현재 트리의 SHA-256은 지금 읽은 내용의 식별값이다.
