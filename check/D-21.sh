#!/usr/bin/env bash
# D-21 인가되지 않은 GRANT OPTION 사용 제한
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import os
import re
import subprocess
import sys

CODE = "D-21"
UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
DBNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")

def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=8, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 조회에 실패했습니다.")
    return result.stdout.strip()

def query(sql, database="postgres"):
    units = command("systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                    "postgresql*.service", "patroni*.service")
    active = {line.split()[0] for line in units.splitlines() if line.split()}
    clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
    if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
        raise ValueError("가동 PostgreSQL 클러스터를 하나로 특정하지 못했습니다.")
    output = command("runuser", "-u", "postgres", "--", "env", "-i",
                     "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2",
                     "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=4000 -c search_path=pg_catalog",
                     "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                     "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-c", sql)
    return json.loads(output)

def report():
    try:
        baseline = json.loads(os.environ.get("ALBATROSS_CCE_BASELINE") or "{}")
        if not isinstance(baseline, dict):
            raise ValueError("ALBATROSS_CCE_BASELINE은 JSON 객체여야 합니다.")
        policy = baseline.get(CODE, {})
        if not isinstance(policy, dict):
            raise ValueError("D-21 기준값은 JSON 객체여야 합니다.")
        allowed = policy.get("allowed_grant_roles")
        if allowed is not None and (not isinstance(allowed, list) or
                                    not all(isinstance(name, str) and name for name in allowed)):
            raise ValueError("D-21.allowed_grant_roles는 역할 이름 목록이어야 합니다.")
        names = query("SELECT COALESCE(json_agg(datname ORDER BY datname), '[]')::text "
                      "FROM pg_database WHERE datallowconn AND NOT datistemplate")
        databases = [name for name in names if isinstance(name, str) and DBNAME.fullmatch(name)]
        violations = set()
        skipped = len(names) - len(databases)
        sql = """
            WITH object_grants AS (
                SELECT acl.grantee, acl.grantor, c.relname AS object_name
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
                WHERE acl.is_grantable AND acl.grantee <> c.relowner
                  AND n.nspname NOT IN ('pg_catalog','information_schema')
                  AND n.nspname !~ '^pg_(toast|temp)'
                UNION ALL
                SELECT acl.grantee, acl.grantor, p.proname AS object_name
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
                WHERE acl.is_grantable AND acl.grantee <> p.proowner
                  AND n.nspname NOT IN ('pg_catalog','information_schema')
                  AND n.nspname !~ '^pg_(toast|temp)'
            )
            SELECT COALESCE(json_agg(DISTINCT CASE WHEN g.grantee=0 THEN 'PUBLIC' ELSE r.rolname END)
                            FILTER (WHERE g.grantee=0 OR NOT COALESCE(r.rolsuper,false)), '[]')::text
            FROM object_grants g LEFT JOIN pg_roles r ON r.oid=g.grantee
        """
        for database in databases:
            names_with_grant = query(sql, database)
            violations.update((database, name) for name in names_with_grant)
        if skipped:
            status, reason, rc = "unknown", "manual_review_required", 2
            evidence = f"일부 DB 이름을 안전하게 조회하지 못했습니다({skipped}개)."
        elif not violations:
            status, reason, rc = "pass", None, 0
            evidence = f"DB {len(databases)}개에서 소유자 이외의 GRANT OPTION을 찾지 못했습니다."
        elif allowed is None:
            status, reason, rc = "unknown", "baseline_required", 2
            evidence = f"GRANT OPTION 보유 역할 {len(violations)}개를 찾았습니다. ALBATROSS_CCE_BASELINE의 D-21.allowed_grant_roles 기준이 필요합니다."
        else:
            extra = {(database, role) for database, role in violations if role not in set(allowed)}
            status, rc = ("fail", 1) if extra else ("pass", 0)
            reason = None
            evidence = (f"허용 기준 밖 GRANT OPTION 역할 {len(extra)}개를 찾았습니다." if extra
                        else f"GRANT OPTION 역할 {len(violations)}개가 허용 기준 안에 있습니다.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status, reason, rc, evidence = "unknown", "manual_review_required", 2, str(exc)[:1024]
    print(json.dumps({"schema_version": 1, "code": CODE, "status": status,
                      "reason_code": reason, "evidence": evidence}, ensure_ascii=False))
    return rc

sys.exit(report())
PY
