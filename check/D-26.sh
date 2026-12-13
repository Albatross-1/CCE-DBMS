#!/usr/bin/env bash
# /check/D-26.sh
# D-26 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
#
# logging_collector(가이드 PostgreSQL Step 1)와 기관 정책으로 지정한 감사 설정값을 확인한다.
# [양호] logging_collector가 on이고 지정한 감사 설정값이 모두 적용됨
# [취약] logging_collector가 off이거나 지정한 감사 설정값과 다름
# [기준값] ALBATROSS_CCE_BASELINE의 "D-26": {"required_settings": {"log_connections": "on", "log_disconnections": "on", "log_statement": "ddl"}}  # 선택
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 666쪽
# [실행] sudo bash check/D-26.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-26"

UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
DATABASE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")


def query(statement, database="postgres"):
    units = command("systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                    "postgresql*.service", "patroni*.service")
    active = {line.split()[0] for line in units.splitlines() if line.split()}
    clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
    if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
        raise ValueError("점검할 PostgreSQL 가동 클러스터를 하나로 특정하지 못했습니다.")
    return command("runuser", "-u", "postgres", "--", "env", "-i",
                   "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2", "PGOPTIONS=-c default_transaction_read_only=on "
                   "-c statement_timeout=3000 -c search_path=pg_catalog",
                   "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                   "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-c", statement).strip()


def query_json(statement, database="postgres"):
    output = query(statement, database)
    try:
        return json.loads(output)
    except ValueError:
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.") from None


def databases():
    """접속 가능한 비템플릿 DB와 이름 형식 때문에 건너뛴 DB 수를 돌려준다."""
    names = query_json("SELECT COALESCE(json_agg(datname ORDER BY datname), '[]')::text "
                       "FROM pg_database WHERE datallowconn AND NOT datistemplate")
    usable = [name for name in names if isinstance(name, str) and DATABASE_NAME.fullmatch(name)]
    return usable, len(names) - len(usable)


def baseline():
    """mgmt가 ALBATROSS_CCE_BASELINE으로 넘긴 기준값 중 이 항목의 값을 읽는다."""
    try:
        data = json.loads(os.environ.get("ALBATROSS_CCE_BASELINE") or "{}")
    except ValueError:
        raise ValueError("ALBATROSS_CCE_BASELINE이 올바른 JSON이 아닙니다.") from None
    section = data.get(CODE) if isinstance(data, dict) else None
    return section if isinstance(section, dict) else {}


def names(section, key):
    """기준값의 이름 목록을 집합으로 돌려준다. 지정하지 않았으면 None."""
    value = section.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"기준값 {CODE}.{key}는 문자열 목록이어야 합니다.")
    return set(value)


def listed(values, limit=10):
    values = sorted(values)
    text = ", ".join(values[:limit]) or "없음"
    return text + (f" 외 {len(values) - limit}개" if len(values) > limit else "")


def missing(key):
    return f"기준값 {CODE}.{key}가 지정되지 않아 판정을 보류합니다."

SETTING = re.compile(r"[a-z_][a-z0-9_.]{0,62}")
INFO = ("log_connections", "log_disconnections", "log_statement")


def normalized(value):
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value).strip().lower()


def collect_evidence():
    required = baseline().get("required_settings") or {}
    if not isinstance(required, dict) or not all(isinstance(key, str) and SETTING.fullmatch(key) for key in required):
        raise ValueError(f"기준값 {CODE}.required_settings는 '설정 이름: 값' 형식이어야 합니다.")
    keys = sorted({"logging_collector", *INFO, *required})
    pairs = ", ".join(f"'{key}', current_setting('{key}', true)" for key in keys)
    values = query_json(f"SELECT json_build_object({pairs})::text")
    shown = ", ".join(f"{key}={values.get(key)}" for key in ("logging_collector", *INFO))
    if normalized(values.get("logging_collector")) != "on":
        return 1, f"감사 로그 저장(logging_collector)이 꺼져 있습니다. {shown}"
    different = [f"{key}={values.get(key)}(기준 {normalized(value)})" for key, value in required.items()
                 if normalized(values.get(key)) != normalized(value)]
    if different:
        return 1, f"감사 로그 정책과 다른 설정 {len(different)}건: {', '.join(different[:10])}"
    policy = f", 정책 설정 {len(required)}건 일치" if required else ""
    return 0, f"logging_collector가 켜져 있습니다{policy}. {shown}"


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


def report():
    verdict = 2
    try:
        verdict, evidence = collect_evidence()
    except ValueError as exc:
        evidence = str(exc)
    except (OSError, subprocess.SubprocessError):
        evidence = "PostgreSQL 실행 상태나 설정을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": "pass" if verdict == 0 else "fail" if verdict == 1 else "unknown",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
