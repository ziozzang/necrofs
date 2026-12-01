# 플러그인 메시지

외부 분석 프로그램은 filter의 후보 한 건을 담은 JSON 요청 한 줄을 읽는다. 요청 필드는 schema(1)와 candidate, 응답 필드는 schema(1)와 notes(문자열 목록)다. `necrofs schema plugin-request`와 `necrofs schema plugin-response`로 규격을 볼 수 있다. 이번 버전에서는 분석 프로그램을 별도로 실행한다. 복구 상태·해시·출력 경로는 necrofs가 관리한다.

```python
import json
import sys

for line in sys.stdin:
    request = json.loads(line)
    if request["schema"] != 1:
        raise ValueError("지원하지 않는 버전")
    count = len(request["candidate"]["damaged_ranges"])
    print(json.dumps({"schema": 1, "notes": [f"손상 구간 {count}개"]}))
```
