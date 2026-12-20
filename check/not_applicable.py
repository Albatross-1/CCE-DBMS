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
target = title
required = {
    "D-12": "Oracle Listener",
    "D-15": "Oracle Listener 로그 및 추적 파일",
    "D-16": "Windows 인증 환경",
    "D-18": "Oracle 역할 관리",
    "D-19": "Oracle 인증 매개변수",
    "D-23": "SQL Server xp_cmdshell",
    "D-24": "Registry Procedure 지원 환경",
}.get(code, "점검 기준에서 지정한 제품 또는 운영체제")
print(json.dumps({
    "schema_version": 1, "code": code, "title": title,
    "status": "not_applicable", "reason_code": "not_applicable",
    "evidence": reason, "verdict_reason": reason,
    "observations": [{"target": "점검 환경", "current": "Linux PostgreSQL",
                      "expected": required, "ok": None, "note": "다른 제품 또는 운영체제에 해당합니다.",
                      "decisive": False},
                     {"target": target, "current": "적용 제외",
                      "expected": required, "ok": None, "note": reason,
                      "decisive": True}],
    "fix_snippet": None,
}, ensure_ascii=False))
sys.exit(0)
