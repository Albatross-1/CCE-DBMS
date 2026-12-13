#!/usr/bin/env bash
# /check/D-03.sh
# D-03 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
#
# 비밀번호 있는 로그인 역할의 유효기간(VALID UNTIL)과 복잡도 적용 방식을 기관 정책값과 대조한다.
# [양호] 모든 비밀번호에 정책 일수 이내의 만료일이 있고 복잡도 정책(passwordcheck 또는 외부 인증)이 적용됨
# [취약] 만료일이 없거나 정책 일수를 넘는 비밀번호가 있거나, 복잡도 정책이 적용되지 않음
# [기준값] ALBATROSS_CCE_BASELINE의 "D-03": {"max_password_days": 90, "complexity": "passwordcheck"}  # complexity: passwordcheck | external
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 603쪽
# [실행] sudo bash check/D-03.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-03"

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

def collect_evidence():
    data = query_json("""
        SELECT json_build_object(
            'roles', COALESCE((SELECT json_agg(json_build_object('name', rolname, 'days',
                CASE WHEN rolvaliduntil IS NULL OR NOT isfinite(rolvaliduntil) THEN NULL
                     ELSE ceil(extract(epoch FROM rolvaliduntil - CURRENT_TIMESTAMP) / 86400) END))
                FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL), '[]'),
            'preload', current_setting('shared_preload_libraries'),
            'password_rules', (SELECT count(*) FROM pg_hba_file_rules
                               WHERE error IS NULL AND type LIKE 'host%'
                                 AND auth_method IN ('md5', 'scram-sha-256', 'password')))::text
        """)
    section = baseline()
    max_days, complexity = section.get("max_password_days"), section.get("complexity")
    unlimited = {role["name"] for role in data["roles"] if role["days"] is None}
    summary = f"비밀번호 있는 로그인 역할 {len(data['roles'])}개, 만료일 미설정 {len(unlimited)}개"
    if max_days is None or complexity is None:
        return 2, summary + ". " + missing("max_password_days/complexity")
    if not isinstance(max_days, int) or max_days <= 0 or complexity not in ("passwordcheck", "external"):
        raise ValueError(f"기준값 {CODE}의 max_password_days(양의 정수)와 complexity(passwordcheck|external)를 확인하세요.")
    too_long = {role["name"] for role in data["roles"] if role["days"] is not None and role["days"] > max_days}
    libraries = {item.strip() for item in data["preload"].split(",") if item.strip()}
    if complexity == "passwordcheck":
        enforced = "passwordcheck" in libraries
        rule = "passwordcheck 모듈 " + ("적용" if enforced else "미적용")
    else:
        enforced = data["password_rules"] == 0
        rule = f"외부 인증 기준, 비밀번호 방식 원격 규칙 {data['password_rules']}건"
    problems = []
    if unlimited:
        problems.append(f"만료일 미설정: {listed(unlimited)}")
    if too_long:
        problems.append(f"{max_days}일 초과: {listed(too_long)}")
    if not enforced:
        problems.append(f"복잡도 정책 미적용({rule})")
    if problems:
        return 1, summary + ". " + "; ".join(problems)
    return 0, f"{summary}. 모든 비밀번호가 {max_days}일 이내 만료, {rule}"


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
