#!/usr/bin/env python3
"""Emit an explicit manual-review result for controls that need product policy or operator evidence."""
import json
import sys

if len(sys.argv) != 4:
    print(json.dumps({"schema_version": 1, "status": "unknown",
                      "reason_code": "invalid_arguments",
                      "evidence": "코드, 제목, 수동 확인 사유가 필요합니다."}, ensure_ascii=False))
    sys.exit(2)
code, title, reason = sys.argv[1:]
print(json.dumps({"schema_version": 1, "code": code, "title": title,
                  "status": "unknown", "reason_code": "manual_review_required",
                  "evidence": reason}, ensure_ascii=False))
sys.exit(2)
