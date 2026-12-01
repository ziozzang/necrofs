# Plugin messages

An external analysis tool can read one UTF-8 JSON object per line. The request contains `schema: 1` and a candidate from the filter report. The response contains `schema: 1` and an array of textual notes. Consumers validate messages with `necrofs schema plugin-request` and `necrofs schema plugin-response`. These schemas support standalone analysis. This release has no plugin launcher.

This standalone Python example reads requests on stdin and writes one reply per request. A note can describe missing bytes. The scanner owns status, output paths and hashes.

```python
import json
import sys

for line in sys.stdin:
    request = json.loads(line)
    if request["schema"] != 1:
        raise ValueError("unsupported request version")
    intervals = request["candidate"]["damaged_ranges"]
    print(json.dumps({"schema": 1, "notes": [f"{len(intervals)} damaged ranges"]}))
```
