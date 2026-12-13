#!/usr/bin/env python3
"""Report controls that do not apply to the PostgreSQL check scope."""
import json
import sys

if len(sys.argv) != 4:
    print(json.dumps({"schema_version": 1, "status": "unknown",
                      "reason_code": "invalid_arguments",
                      "evidence": "코드, 제목, 적용 제외 사유가 필요합니다."}, ensure_ascii=False))
    sys.exit(2)
code, title, reason = sys.argv[1:]
print(json.dumps({"schema_version": 1, "code": code, "title": title,
                  "status": "not_applicable", "reason_code": "not_applicable",
                  "evidence": reason}, ensure_ascii=False))
sys.exit(0)
