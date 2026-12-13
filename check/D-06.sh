#!/usr/bin/env bash
# /check/D-06.sh
# D-06 DB 사용자 계정을 개별적으로 부여하여 사용
#
# 로그인 가능 역할마다 사용 주체(사람 또는 서비스)가 지정됐는지와 postgres 계정의 원격 공용 사용을 확인한다. (가이드 PostgreSQL Step 1)
# [양호] 모든 로그인 역할에 사용 주체가 지정되고 postgres 계정을 원격에서 쓰지 않음
# [취약] 사용 주체가 없는 로그인 역할이 있거나 postgres 계정으로 원격 접속 중
# [기준값] ALBATROSS_CCE_BASELINE의 "D-06": {"account_owners": {"postgres": "DBA 로컬 관리", "replicator": "Patroni 복제", "app": "FastAPI 서비스"}}
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 616쪽
# [실행] sudo bash check/D-06.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-06"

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


def remote_clients(addresses):
    """루프백(127.0.0.0/8, ::1) 연결을 뺀다. Patroni heartbeat·restapi는 127.0.0.1로 접속한다."""
    return [address for address in addresses if not ipaddress.ip_address(address).is_loopback]


def collect_evidence():
    data = query_json("""
        SELECT json_build_object(
            'roles', COALESCE((SELECT json_agg(rolname ORDER BY rolname) FROM pg_roles
                               WHERE rolcanlogin AND rolname !~ '^pg_'), '[]'),
            'postgres_clients', COALESCE((SELECT json_agg(host(client_addr)) FROM pg_stat_activity
                                          WHERE backend_type = 'client backend' AND usename = 'postgres'
                                            AND client_addr IS NOT NULL AND pid <> pg_backend_pid()), '[]'))::text
        """)
    roles = set(data["roles"])
    remote = remote_clients(data["postgres_clients"])
    if remote:
        return 1, f"기본 계정 postgres로 원격 접속한 세션 {len(remote)}개가 있어 공용 계정으로 사용 중입니다."
    owners = baseline().get("account_owners")
    if owners is None:
        return 2, f"로그인 가능 역할 {len(roles)}개: {listed(roles)}. " + missing("account_owners")
    if not isinstance(owners, dict) or not all(isinstance(value, str) and value for value in owners.values()):
        raise ValueError(f"기준값 {CODE}.account_owners는 '역할: 사용 주체' 형식이어야 합니다.")
    unassigned = roles - set(owners)
    if unassigned:
        return 1, f"사용 주체가 지정되지 않은 로그인 역할 {len(unassigned)}개: {listed(unassigned)}"
    return 0, f"로그인 가능 역할 {len(roles)}개 모두 사용 주체가 지정되어 있습니다: {listed(roles)}"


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
