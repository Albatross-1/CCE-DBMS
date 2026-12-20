#!/usr/bin/env bash
# D-13 불필요한 ODBC/OLE-DB 데이터 소스와 드라이버 제거
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import shutil
import subprocess
import sys

CODE = "D-13"

def emit(result):
    """화면에는 안내 주석만 제공하고 기존 판정은 그대로 전달한다."""
    result.setdefault("verdict_reason", result["evidence"])
    rows = result.setdefault("observations", [])
    result["fix_snippet"] = None
    if result["status"] in ("fail", "unknown"):
        if not rows:
            result["observations"] = [{
                "target": CODE, "current": "수집 미완료", "expected": None,
                "ok": None, "note": result["evidence"], "decisive": True,
            }]
        if not rows or result.get("reason_code") == "baseline_required":
            lines = ["# 점검 근거 또는 승인 기준을 먼저 확인하세요.",
                     "# 확인 전에는 설정을 변경하지 마세요."]
        else:
            lines = ["# 드라이버와 데이터 원본을 업무 애플리케이션 목록과 대조하세요.", "# 사용 여부가 확인되기 전에는 등록 정보를 삭제하지 마세요."]
        result["fix_snippet"] = {
            "language": "ini", "title": "ODBC 등록 항목 검토", "lines": lines,
        }
    print(json.dumps(result, ensure_ascii=False))


def report():
    tool = shutil.which("odbcinst")
    if not tool:
        observations = [{"target": "ODBC drivers / data sources", "current": "ODBC 관리 도구 없음",
                         "expected": "설치된 미승인 항목 없음", "ok": True,
                         "note": "PostgreSQL 호스트에서 ODBC 점검 대상이 발견되지 않음", "decisive": True}]
        emit({"schema_version": 1, "code": CODE, "status": "pass",
                          "reason_code": "not_applicable", "evidence": "ODBC 데이터 원본 관리 도구가 없어 적용 대상이 없습니다.",
                          "verdict_reason": "ODBC 관리 도구가 없어 적용 대상이 없습니다.",
                          "observations": observations})
        return 0
    found = {}
    for key, flag in (("drivers", "-q -d"), ("data_sources", "-q -s")):
        try:
            result = subprocess.run([tool, *flag.split()], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, universal_newlines=True,
                                    timeout=8, check=False)
        except (OSError, subprocess.SubprocessError):
            emit({"schema_version": 1, "code": CODE, "status": "unknown",
                              "reason_code": "manual_review_required",
                              "evidence": "ODBC 드라이버/데이터 원본 조회에 실패했습니다."})
            return 2
        if result.returncode == 0:
            found[key] = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        elif result.returncode == 1:
            found[key] = []
        else:
            emit({"schema_version": 1, "code": CODE, "status": "unknown",
                              "reason_code": "manual_review_required",
                              "evidence": "ODBC 드라이버/데이터 원본을 조회하지 못했습니다."})
            return 2
    observations = [
        {"target": "ODBC drivers", "current": "{}개".format(len(found["drivers"])),
         "expected": "업무에서 승인한 드라이버만 설치", "ok": True if not found["drivers"] else None,
         "note": "설치 항목의 실제 사용 여부는 애플리케이션 인벤토리로 확인", "decisive": True},
        {"target": "ODBC data sources", "current": "{}개".format(len(found["data_sources"])),
         "expected": "업무에서 승인한 데이터 원본만 등록", "ok": True if not found["data_sources"] else None,
         "note": "데이터 원본 이름과 연결 애플리케이션을 운영자가 대조해야 함", "decisive": True},
    ]
    if not found["drivers"] and not found["data_sources"]:
        status, reason, evidence, rc = "pass", "not_applicable", "ODBC 항목이 설치되어 있지 않습니다.", 0
    else:
        status, reason, rc = "unknown", "manual_review_required", 2
        evidence = f"ODBC 드라이버 {len(found['drivers'])}개, 데이터 원본 {len(found['data_sources'])}개. 사용 여부는 애플리케이션 목록과 대조해야 합니다."
    emit({"schema_version": 1, "code": CODE, "status": status,
                      "reason_code": reason, "evidence": evidence,
                      "verdict_reason": evidence, "observations": observations})
    return rc

sys.exit(report())
PY
