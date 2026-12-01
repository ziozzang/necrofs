# 출력 읽기

inspect는 기하 정보, 기능 비트와 이름, 위험 신호, 읽기 오류 구간을 출력한다. --live-tree는 현재 트리와 일반 파일 해시도 표시한다. 예정된 dump는 검증된 후보를 files/에, 나머지를 files_partial/에 쓴다. manifest에서 엔진, 상태, 손상 구간, 삭제 시각, 원래 mtime을 확인한다. 카탈로그와 recovery.log에도 출력 경로 검사를 적용한다.
