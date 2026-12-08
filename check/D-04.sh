#!/usr/bin/env bash
# /check/D-04.sh
# D-04 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용
#
# 관리 특성이 있는 역할, 로그인 가능 슈퍼유저 및 직접 멤버십을 집계한다.
# [양호] 관리 권한이 승인된 계정과 그룹에만 부여됨
# [수동 확인] 중첩 멤버십과 위임된 권한을 승인된 관리자 목록과 대조한다.
# [기준] 2026 KISA 상세가이드 608쪽
# [실행] sudo bash check/D-04.sh (읽기 전용)
# [종료 코드] 2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-04"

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
        WITH privileged AS (
            SELECT oid, rolcanlogin, rolsuper FROM pg_roles
            WHERE rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
        )
        SELECT count(*), count(*) FILTER (WHERE rolsuper AND rolcanlogin),
               (SELECT count(*) FROM pg_auth_members WHERE roleid IN (SELECT oid FROM privileged))
        FROM privileged
        """).split("|")
    if len(fields) != 3 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    return ("관리 특성이 있는 역할 {0}개, 로그인 가능한 슈퍼유저 {1}개, 해당 역할에 대한 직접 멤버십 {2}건. "
            "승인된 관리자와 중첩 멤버십, 위임된 관리 권한을 대조하세요.").format(*fields)


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


def report():
    try:
        evidence = collect_evidence()
    except ValueError as exc:
        evidence = str(exc)
    except (OSError, subprocess.SubprocessError):
        evidence = "PostgreSQL 실행 상태나 설정을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": "fail",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return 2


sys.exit(report())
PY
