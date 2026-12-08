#!/usr/bin/env bash
# /check/D-20.sh
# D-20 인가되지 않은 Object Owner의 제한
#
# 기본 postgres DB의 사용자 영역 테이블·뷰·시퀀스 등 소유 역할을 집계한다.
# [양호] DB 객체의 소유권이 승인된 관리자 또는 업무 역할에만 부여됨
# [수동 확인] 각 DB의 스키마와 객체 소유자를 승인 목록과 대조한다.
# [기준] 2026 KISA 상세가이드 652쪽
# [실행] sudo bash check/D-20.sh (읽기 전용)
# [종료 코드] 2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-20"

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
        WITH objects AS (
            SELECT relowner AS owner FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname !~ '^pg_(toast|temp)'
        )
        SELECT count(*), count(DISTINCT owner),
               count(*) FILTER (WHERE NOT COALESCE(rolsuper, false)),
               (SELECT count(*) FROM pg_database WHERE datallowconn AND NOT datistemplate)
        FROM objects LEFT JOIN pg_roles ON oid = owner
        """).split("|")
    if len(fields) != 4 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    return ("postgres DB의 사용자 영역 테이블·뷰·시퀀스 등 {0}개, 고유 소유 역할 {1}개, 비슈퍼유저 소유 객체 {2}개, 접속 가능 비템플릿 DB {3}개. "
            "각 DB의 스키마와 객체 소유 역할을 승인 목록과 대조하세요.").format(*fields)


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
