#!/usr/bin/env bash
# D-22 데이터베이스 자원 제한 정책 설정
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import os
import re
import subprocess
import sys

CODE = "D-22"
UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
SETTING = re.compile(r"[a-z_][a-z0-9_.]{0,62}")
SECRET_SETTING = re.compile(r"conninfo|password|passphrase|secret|key|command", re.I)

def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=8, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 조회에 실패했습니다.")
    return result.stdout.strip()

def query(sql):
    units = command("systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                    "postgresql*.service", "patroni*.service")
    active = {line.split()[0] for line in units.splitlines() if line.split()}
    clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
    if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
        raise ValueError("가동 PostgreSQL 클러스터를 하나로 특정하지 못했습니다.")
    output = command("runuser", "-u", "postgres", "--", "env", "-i", "PATH=/usr/bin:/bin",
                     "PGCONNECT_TIMEOUT=2", "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=4000 -c search_path=pg_catalog",
                     "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                     "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql)
    return json.loads(output)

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
        if result.get("reason_code") == "baseline_required":
            lines = ["# D-22.required_settings에 기관이 승인한 설정 이름과 단위를 포함한 값을 지정하세요.",
                     "# 적용 중인 값을 그대로 기준으로 채택하지 말고 D-22를 다시 점검하세요."]
        elif result["status"] == "fail":
            count = sum(row.get("ok") is False for row in rows)
            lines = ["# 현재 상태 표의 미충족 설정 {}건에서 실제값과 기준값의 단위를 대조하세요.".format(count),
                     "# 서버 및 역할별 적용 범위와 재시작 필요 여부를 확인하고 D-22를 재점검하세요."]
        else:
            lines = ["# 자원 제한 기준값의 형식과 DB 접속 상태를 확인하세요.",
                     "# 값을 수집하기 전에는 설정을 변경하지 말고 D-22를 다시 점검하세요."]
        result["fix_snippet"] = {
            "language": "ini", "title": "자원 제한 기준 검토", "lines": lines,
        }
    print(json.dumps(result, ensure_ascii=False))


def report():
    try:
        data = json.loads(os.environ.get("ALBATROSS_CCE_BASELINE") or "{}")
        policy = data.get(CODE, {}) if isinstance(data, dict) else {}
        required = policy.get("required_settings")
        if not isinstance(required, dict) or not required:
            evidence = "PostgreSQL 자원 제한은 기관 기준값에 따라 달라 D-22.required_settings가 필요합니다."
            emit({"schema_version": 1, "code": CODE, "status": "unknown",
                              "reason_code": "baseline_required",
                              "evidence": evidence, "verdict_reason": evidence,
                              "observations": [{"target": "D-22.required_settings", "current": "기관 기준값 미지정",
                                                "expected": "승인된 자원 제한 설정", "ok": None,
                                                "note": "기준값을 지정하면 해당 설정의 실제값을 자동 비교합니다.", "decisive": True}]})
            return 2
        if not all(isinstance(k, str) and SETTING.fullmatch(k) and isinstance(v, (str, int, bool))
                   for k, v in required.items()):
            raise ValueError("D-22.required_settings는 유효한 설정 이름과 값의 객체여야 합니다.")
        pairs = []
        for key in sorted(required):
            literal = "'" + key.replace("'", "''") + "'"
            pairs.extend([literal, f"current_setting({literal}, true)"])
        values = query("SELECT json_build_object(" + ",".join(pairs) + ")::text")
        def normalize(value):
            if isinstance(value, bool):
                return "on" if value else "off"
            return str(value).strip().lower()
        different = [key for key, value in required.items()
                     if values.get(key) is None or normalize(values[key]) != normalize(value)]
        def clip(value):
            text = " ".join(str(value).split())
            return text if len(text) <= 200 else text[:199] + "…"

        observations = [{"target": key, "current": "(값 숨김)" if SECRET_SETTING.search(key) else "(미설정)" if values.get(key) is None else str(values[key]),
                         "expected": None if SECRET_SETTING.search(key) else "on" if value is True else "off" if value is False else clip(value),
                         "ok": key not in different,
                         "note": "D-22.required_settings 기관 기준값과 비교", "decisive": key in different}
                        for key, value in sorted(required.items())]
        for row in observations:
            row["current"] = clip(row["current"])
        if not different:
            for row in observations:
                row["decisive"] = True
        observations.sort(key=lambda row: (not row["decisive"], row["ok"] is not False))
        if len(observations) > 30:
            omitted = len(observations) - 29
            observations = observations[:29] + [{"target": "(생략)", "current": "{}개 더 있음".format(omitted),
                                                  "expected": None, "ok": None, "note": "현재 상태 추가 행 생략", "decisive": False}]
        if different:
            status, rc = "fail", 1
            evidence = f"승인된 자원 제한 설정과 다른 항목 {len(different)}개: {', '.join(different[:10])}"
        else:
            status, rc = "pass", 0
            evidence = f"승인된 자원 제한 설정 {len(required)}개가 모두 적용되어 있습니다."
        reason = None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status, reason, rc, evidence = "unknown", "manual_review_required", 2, str(exc)[:1024]
        observations = []
    emit({"schema_version": 1, "code": CODE, "status": status,
                      "reason_code": reason, "evidence": evidence, "verdict_reason": evidence,
                      "observations": observations})
    return rc

sys.exit(report())
PY
