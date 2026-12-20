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
# 화면의 복사 기능을 사용해도 실행되지 않는 주석으로만 안내한다.
GUIDANCE = {
    "D-05": [
        "# DB 자체 인증과 외부 인증 중 각 계정이 사용하는 방식을 확인하세요.",
        "# 인증 시스템의 비밀번호 이력 보관 개수와 재사용 제한 기간을 기관 정책과 대조하세요.",
        "# 정책이 적용되는 계정 범위와 최근 검증 결과를 기록하세요. 실제 비밀번호는 기록하지 마세요.",
    ],
    "D-09": [
        "# 인증 시스템의 로그인 실패 횟수 기준, 집계 시간, 잠금 시간과 해제 절차를 확인하세요.",
        "# 기관 정책과 대조하고 서비스 계정에 적용되는 예외의 승인 기록을 확인하세요.",
        "# 운영 계정 대신 격리된 시험 계정의 잠금 및 해제 기록을 증빙으로 남기세요.",
    ],
    "D-17": [
        "# 감사 기록을 저장하는 테이블과 소유자, 접근이 승인된 관리자 목록을 확인하세요.",
        "# 직접 부여한 권한과 역할 상속 및 PUBLIC을 통해 얻는 조회·변경·삭제 권한을 대조하세요.",
        "# 승인 범위를 벗어난 권한은 감사 수집과 보관에 미치는 영향을 검토한 뒤 담당자에게 조치를 요청하세요.",
    ],
}
snippet = None
if code in GUIDANCE:
    snippet = {"language": "shell", "title": target + " 수동 검토 안내",
               "lines": GUIDANCE[code]}

print(json.dumps({
    "schema_version": 1, "code": code, "title": title,
    "status": "unknown", "reason_code": "manual_review_required",
    "evidence": reason, "verdict_reason": reason,
    "observations": [{"target": target, "current": "외부 증빙 확인 필요",
                      "expected": required, "ok": None, "note": reason,
                      "decisive": True}],
    "fix_snippet": snippet,
}, ensure_ascii=False))
sys.exit(2)
