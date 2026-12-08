#!/usr/bin/env bash
# /check/D-11.sh
# D-11 DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
#
# 기본 postgres DB에서 지정된 민감 카탈로그의 직접 SELECT 부여를 집계한다.
# [양호] 민감한 시스템 테이블에 승인된 DBA 역할만 접근할 수 있음
# [수동 확인] 다른 DB와 열 단위 권한, 역할 상속을 포함한 유효 권한을 확인한다.
# [기준] 2026 KISA 상세가이드 633쪽
# [실행] sudo bash check/D-11.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-11"

import re

UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")


def query(statement):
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
                   "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", statement).strip()


def collect_evidence():
    fields = query("""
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
        SELECT (SELECT count(*) FROM sensitive),
               count(*) FILTER (WHERE grants.grantee = 0),
               count(*) FILTER (WHERE grants.grantee <> 0 AND NOT COALESCE(r.rolsuper, false)),
               (SELECT count(*) FROM pg_database WHERE datallowconn AND NOT datistemplate),
               (SELECT count(*) FROM pg_namespace n
                CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
                WHERE n.nspname = 'pg_catalog' AND acl.grantee = 0 AND acl.privilege_type = 'USAGE')
        FROM grants LEFT JOIN pg_roles r ON r.oid = grants.grantee
        """).split("|")
    if len(fields) != 5 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    if int(fields[1]) and int(fields[4]):
        return 1, ("postgres DB의 pg_catalog 스키마에 PUBLIC USAGE가 있고 "
                   f"민감 카탈로그에 PUBLIC SELECT가 {fields[1]}건 부여되어 있습니다.")
    return 2, ("postgres DB의 민감 카탈로그 {0}개, PUBLIC SELECT 부여 {1}건, 슈퍼유저가 아닌 역할에 직접 부여 {2}건, 접속 가능 비템플릿 DB {3}개. "
            "대상 DB별 열 권한과 역할 상속을 포함한 유효 권한을 DBA 승인 목록과 대조하세요.").format(*fields)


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
                      "status": "pass" if verdict == 0 else "fail",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
