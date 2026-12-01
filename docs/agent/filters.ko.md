# 필터 안내

scan·dump의 --uid·--path-prefix·--deleted-after(이상)·--deleted-before(미만)는 출력 대상을 고른다. 시각은 UTC 날짜 자정·RFC3339·유닉스 초를 받는다. 카탈로그에는 전체 후보를 보관한다. 표현식은 7단계 범위다. 설계는 scan·dump·filter에 삭제 시각, uid, 경로 접두어를 지정한다. 예정 표현식은 `deleted>=2026-11-28`, `uid:1000`, `engine:journal`, `status:verified` 등이다. v0.1 전체 문법은 미확보다. 현재 inspect 옵션은 도움말에서 확인한다.
