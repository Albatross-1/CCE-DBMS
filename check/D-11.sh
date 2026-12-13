#!/usr/bin/env bash
# /check/D-11.sh
# D-11 DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
#
# 접속 가능한 모든 DB에서 민감 시스템 테이블(pg_authid, pg_shadow, pg_user_mapping, pg_subscription)의 SELECT 권한을 확인한다. (가이드 PostgreSQL Step 1)
# [양호] 민감 시스템 테이블에 슈퍼유저와 DBA 역할만 접근 가능
# [취약] PUBLIC 또는 DBA가 아닌 역할에 민감 시스템 테이블 SELECT 권한이 있음
# [기준값] ALBATROSS_CCE_BASELINE의 "D-11": {"dba_roles": ["dba"]}  # 선택. 슈퍼유저는 항상 DBA로 본다
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 633쪽
# [실행] sudo bash check/D-11.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-11"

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
    dba = names(baseline(), "dba_roles") or set()
    usable, skipped = databases()
    violations = set()
    for database in usable:
        grantees = query_json("""
            WITH sensitive AS (
                SELECT c.relacl, c.relowner FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'pg_catalog'
                  AND c.relname IN ('pg_authid', 'pg_shadow', 'pg_subscription', 'pg_user_mapping')
            ), grants AS (
                SELECT acl.grantee FROM sensitive s
                CROSS JOIN LATERAL aclexplode(COALESCE(s.relacl, acldefault('r', s.relowner))) acl
                WHERE acl.privilege_type = 'SELECT' AND acl.grantee <> s.relowner
            )
            SELECT COALESCE(json_agg(DISTINCT CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE r.rolname END)
                            FILTER (WHERE g.grantee = 0 OR NOT COALESCE(r.rolsuper, false)), '[]')::text
            FROM grants g LEFT JOIN pg_roles r ON r.oid = g.grantee
            """, database)
        violations.update(f"{database}:{name}" for name in grantees if name not in dba)
    if violations:
        return 1, f"DBA가 아닌 역할의 민감 시스템 테이블 SELECT 권한 {len(violations)}건: {listed(violations)}"
    if skipped:
        return 2, f"DB {len(usable)}개는 이상 없음, 이름 형식 때문에 확인하지 못한 DB {skipped}개가 있습니다."
    return 0, f"DB {len(usable)}개의 민감 시스템 테이블에 슈퍼유저·DBA 외 접근 권한이 없습니다."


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
