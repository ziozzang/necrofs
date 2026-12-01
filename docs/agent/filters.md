# Filter reference

Scan and dump accept --uid, --path-prefix, --deleted-after (inclusive) and --deleted-before (exclusive). Dates use UTC midnight, RFC3339 or Unix seconds. Selection applies to results. The source-bound catalog keeps all candidates. Stage 7 introduces the expression language. The review specifies deletion time, uid and path-prefix selection for scan, dump and filter. Its planned expressions include `deleted>=2026-11-28`, `uid:1000`, `engine:journal` and `status:verified`. The full v0.1 grammar is outstanding. Inspect accepts the options shown by its help.
