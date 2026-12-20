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
REVIEW = {
    "D-05": ("비밀번호 재사용 제한", "인증 시스템의 이력 보관 및 재사용 제한 정책"),
    "D-09": ("로그인 실패 잠금", "인증 시스템의 실패 횟수 기준, 잠금 시간 및 시험 기록"),
    "D-17": ("감사 테이블 접근 권한", "감사 테이블 목록과 승인된 접근 권한 기록"),
}
target, required = REVIEW.get(code, (title, "담당자 검토 자료"))
print(json.dumps({
    "schema_version": 1, "code": code, "title": title,
    "status": "unknown", "reason_code": "manual_review_required",
    "evidence": reason, "verdict_reason": reason,
    "observations": [{"target": target, "current": "외부 증빙 확인 필요",
                      "expected": required, "ok": None, "note": reason,
                      "decisive": True}],
    "fix_snippet": None,
}, ensure_ascii=False))
sys.exit(2)
