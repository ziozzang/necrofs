# 출력 읽기

inspect는 기하 정보, 기능 비트와 이름, 위험 신호, 읽기 오류 구간을 출력한다. --live-tree는 현재 트리와 일반 파일 해시도 표시한다. dump는 검증된 후보를 files/에, 나머지를 files_partial/에 쓴다. manifest에서 엔진, 상태, 손상 구간, 삭제 시각, 원래 mtime을 확인한다. 카탈로그와 recovery.log에도 출력 경로 검사를 적용한다.

손상 범위는 원래 파일의 바이트 위치 [시작, 끝)이다. 카탈로그에는 블록 배치와 과거 inode·이름 근거가 있다. dump는 원래 파일명의 바이트와 초 단위 mtime을 복원한다. UTF-8이 아닌 출력 경로는 output_encoding=percent-bytes로 표시한다. manifest에는 입력·내용 SHA-256이, recovery.log에는 입력 식별값과 경고가 남는다.
