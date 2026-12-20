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
SECRET_IDENTIFIER = re.compile(r"password|passphrase|secret|token|credential|conninfo|key", re.I)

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
            lines = ["-- D-21.allowed_grant_roles에 승인된 역할 목록을 지정하세요.",
                     "-- 현재 보유자를 일괄 승인하지 말고 승인 기록과 대조한 뒤 D-21을 재점검하세요."]
        elif result["status"] == "fail":
            count = sum(row.get("ok") is False for row in rows)
            lines = ["-- 현재 상태 표에서 미승인 권한 위임 {}건을 확인하세요.".format(count),
                     "-- 대상 DB와 역할을 승인 목록에 대조하고 하위 위임 영향을 검토하세요.",
                     "-- 변경 후 D-21에서 미승인 위임이 남았는지 확인하세요."]
        else:
            lines = ["-- 누락된 DB와 점검 계정의 조회 범위를 확인하세요.",
                     "-- 확인되지 않은 위임은 변경하지 말고 수집 문제 해결 후 D-21을 재점검하세요."]
        result["fix_snippet"] = {
            "language": "sql", "title": "권한 재부여 승인 범위 검토", "lines": lines,
        }
    print(json.dumps(result, ensure_ascii=False))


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
        observations = []
        if skipped:
            status, reason, rc = "unknown", "manual_review_required", 2
            evidence = f"일부 DB 이름을 안전하게 조회하지 못했습니다({skipped}개)."
            observations.append({"target": "접속 가능 DB 목록", "current": "{}개 이름 건너뜀".format(skipped),
                                "expected": "모든 대상 DB 이름 확인", "ok": None,
                                "note": "안전한 DB 식별자 형식으로 확인되지 않아 판정할 수 없음", "decisive": True})
        elif not violations:
            status, reason, rc = "pass", None, 0
            evidence = f"DB {len(databases)}개에서 소유자 이외의 GRANT OPTION을 찾지 못했습니다."
            observations.append({"target": "소유자 이외 GRANT OPTION", "current": "0개",
                                "expected": "0개 또는 승인 기준 내 역할", "ok": True,
                                "note": "점검 대상 모든 DB", "decisive": True})
        elif allowed is None:
            status, reason, rc = "unknown", "baseline_required", 2
            evidence = f"GRANT OPTION 보유 역할 {len(violations)}개를 찾았습니다. ALBATROSS_CCE_BASELINE의 D-21.allowed_grant_roles 기준이 필요합니다."
        else:
            allowed_roles = set(allowed)
            extra = {(database, role) for database, role in violations if role not in allowed_roles}
            status, rc = ("fail", 1) if extra else ("pass", 0)
            reason = None
            evidence = (f"허용 기준 밖 GRANT OPTION 역할 {len(extra)}개를 찾았습니다." if extra
                        else f"GRANT OPTION 역할 {len(violations)}개가 허용 기준 안에 있습니다.")
        if violations:
            allowed_roles = set(allowed) if isinstance(allowed, list) else None
            for database, role in sorted(violations):
                ok = role in allowed_roles if allowed_roles is not None else None
                database_name = "(이름 숨김)" if SECRET_IDENTIFIER.search(database) else database
                role_name = "(이름 숨김)" if SECRET_IDENTIFIER.search(role) else role
                observations.append({"target": "{} / {}".format(database_name, role_name)[:200],
                                     "current": "GRANT OPTION 보유", "expected": "허용된 역할" if allowed_roles is not None else None,
                                     "ok": ok, "note": "DB 객체 소유자 이외의 위임 권한; D-21.allowed_grant_roles 기준",
                                     "decisive": status == "unknown" or (status == "fail" and ok is False) or status == "pass"})
        observations.sort(key=lambda row: (not row["decisive"], row["ok"] is not False))
        if len(observations) > 30:
            omitted = len(observations) - 29
            observations = observations[:29] + [{"target": "(생략)", "current": "{}개 더 있음".format(omitted),
                                                  "expected": None, "ok": None, "note": "현재 상태 추가 행 생략", "decisive": False}]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status, reason, rc, evidence = "unknown", "manual_review_required", 2, str(exc)[:1024]
        observations = []
    emit({"schema_version": 1, "code": CODE, "status": status,
                      "reason_code": reason, "evidence": evidence, "verdict_reason": evidence,
                      "observations": observations})
    return rc

sys.exit(report())
PY
